use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::{thread_rng, Rng};
use reqwest::Client;
use tokio::sync::Notify;
use tokio::time::sleep;

use protocol::transport::{AGENT_ID_HEADER, BATCH_ID_HEADER, SIGNATURE_HEADER};

use crate::signed_batch::SignedBatch;
use crate::spool::Spool;

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub server_url: String,
    pub request_timeout: Duration,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub idle_poll: Duration,
}

enum Delivery {
    Delivered,
    Rejected,
    Retry,
}

fn grow_backoff(current: Duration, max: Duration) -> Duration {
    (current * 2).min(max)
}

fn jitter(base: Duration, current: Duration, rng: &mut impl Rng) -> Duration {
    if current <= base {
        return base;
    }
    let span = (current - base).as_nanos() as u64;
    base + Duration::from_nanos(rng.gen_range(0..=span))
}

pub struct HttpSender {
    client: Client,
    config: HttpConfig,
    spool: Arc<Spool>,
    notify: Arc<Notify>,
    writer_done: Arc<AtomicBool>,
}

impl HttpSender {
    pub fn new(
        config: HttpConfig,
        spool: Arc<Spool>,
        notify: Arc<Notify>,
        writer_done: Arc<AtomicBool>,
    ) -> Self {
        let client = Client::builder()
            .timeout(config.request_timeout)
            .build()
            .expect("build http client");
        Self {
            client,
            config,
            spool,
            notify,
            writer_done,
        }
    }

    pub async fn run(self) -> io::Result<()> {
        let mut backoff = self.config.base_backoff;

        loop {
            match self.spool.oldest()? {
                Some(entry) => {
                    let bytes = entry.read()?;
                    match self.deliver(&bytes).await {
                        Delivery::Delivered => {
                            self.spool.remove(entry)?;
                            backoff = self.config.base_backoff;
                        }
                        Delivery::Rejected => {
                            self.spool.reject(entry)?;
                            backoff = self.config.base_backoff;
                        }
                        Delivery::Retry => {
                            let nap = jitter(self.config.base_backoff, backoff, &mut thread_rng());
                            sleep(nap).await;
                            backoff = grow_backoff(backoff, self.config.max_backoff);
                        }
                    }
                }
                None => {
                    if self.writer_done.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    tokio::select! {
                        _ = self.notify.notified() => {}
                        _ = sleep(self.config.idle_poll) => {}
                    }
                }
            }
        }
    }

    async fn deliver(&self, bytes: &[u8]) -> Delivery {
        let batch = match SignedBatch::decode(bytes) {
            Ok(batch) => batch,
            Err(_) => return Delivery::Rejected,
        };

        let response = self
            .client
            .post(&self.config.server_url)
            .header(AGENT_ID_HEADER, batch.agent_id.to_string())
            .header(BATCH_ID_HEADER, batch.batch_id.to_string())
            .header(SIGNATURE_HEADER, STANDARD.encode(batch.signature))
            .header("content-encoding", "zstd")
            .body(batch.body)
            .send()
            .await;

        match response {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    Delivery::Delivered
                } else if status.is_server_error() || status.as_u16() == 429 {
                    Delivery::Retry
                } else if status.is_client_error() {
                    Delivery::Rejected
                } else {
                    Delivery::Retry
                }
            }
            Err(_) => Delivery::Retry,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::SmallRng;
    use rand::SeedableRng;

    #[test]
    fn grow_backoff_doubles_and_caps_at_max() {
        let max = Duration::from_secs(60);
        assert_eq!(grow_backoff(Duration::from_secs(1), max), Duration::from_secs(2));
        assert_eq!(grow_backoff(Duration::from_secs(40), max), max);
        assert_eq!(grow_backoff(max, max), max);
    }

    #[test]
    fn jitter_stays_within_base_and_current() {
        let mut rng = SmallRng::seed_from_u64(7);
        let base = Duration::from_millis(100);
        let current = Duration::from_secs(10);
        for _ in 0..10_000 {
            let picked = jitter(base, current, &mut rng);
            assert!(picked >= base, "{picked:?} below base");
            assert!(picked <= current, "{picked:?} above current");
        }
    }

    #[test]
    fn jitter_returns_base_when_current_equals_base() {
        let mut rng = SmallRng::seed_from_u64(1);
        let base = Duration::from_millis(250);
        assert_eq!(jitter(base, base, &mut rng), base);
    }
}

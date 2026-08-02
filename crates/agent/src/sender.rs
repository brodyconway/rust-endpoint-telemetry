use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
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
                            sleep(backoff).await;
                            backoff = (backoff * 2).min(self.config.max_backoff);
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

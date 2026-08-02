use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use agent::sender::{HttpConfig, HttpSender};
use agent::signed_batch::SignedBatch;
use agent::spool::Spool;
use tempfile::tempdir;
use tokio::sync::Notify;
use uuid::Uuid;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config(server_url: String) -> HttpConfig {
    HttpConfig {
        server_url,
        request_timeout: Duration::from_secs(5),
        base_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(5),
        idle_poll: Duration::from_millis(10),
    }
}

fn drain_sender(server_url: String, spool: Arc<Spool>) -> HttpSender {
    HttpSender::new(
        config(server_url),
        spool,
        Arc::new(Notify::new()),
        Arc::new(AtomicBool::new(true)),
    )
}

fn envelope(body: &[u8]) -> Vec<u8> {
    SignedBatch {
        agent_id: Uuid::new_v4(),
        batch_id: Uuid::new_v4(),
        signature: [0u8; 64],
        body: body.to_vec(),
    }
    .encode()
}

#[tokio::test]
async fn delivers_all_spooled_batches_in_order_with_headers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events/batch"))
        .and(header_exists("x-agent-id"))
        .and(header_exists("x-batch-id"))
        .and(header_exists("x-signature"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(&envelope(b"one")).unwrap();
    spool.write(&envelope(b"two")).unwrap();
    spool.write(&envelope(b"three")).unwrap();

    let url = format!("{}/v1/events/batch", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap(), "spool should be drained");

    let requests = server.received_requests().await.unwrap();
    let bodies: Vec<&[u8]> = requests.iter().map(|r| r.body.as_slice()).collect();
    assert_eq!(bodies, vec![b"one".as_slice(), b"two", b"three"]);
}

#[tokio::test]
async fn retries_until_server_recovers_without_losing_the_batch() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(&envelope(b"payload")).unwrap();

    let url = format!("{}/v1/events/batch", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap());
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests.last().unwrap().body, b"payload");
}

#[tokio::test]
async fn poison_batch_is_dead_lettered_not_retried_forever() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(&envelope(b"bad")).unwrap();

    let url = format!("{}/v1/events/batch", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap());
    assert_eq!(spool.rejected_len().unwrap(), 1);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
}

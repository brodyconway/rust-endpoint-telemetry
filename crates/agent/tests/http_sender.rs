use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use agent::sender::{HttpConfig, HttpSender};
use agent::spool::Spool;
use tempfile::tempdir;
use tokio::sync::Notify;
use wiremock::matchers::{method, path};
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

#[tokio::test]
async fn delivers_all_spooled_batches_in_order_and_empties_spool() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    spool.write(b"[1]").unwrap();
    spool.write(b"[2]").unwrap();
    spool.write(b"[3]").unwrap();

    let url = format!("{}/v1/events", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap(), "spool should be drained");

    let requests = server.received_requests().await.unwrap();
    let bodies: Vec<&[u8]> = requests.iter().map(|r| r.body.as_slice()).collect();
    assert_eq!(bodies, vec![b"[1]".as_slice(), b"[2]", b"[3]"]);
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
    spool.write(b"[42]").unwrap();

    let url = format!("{}/v1/events", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap(), "batch should be delivered eventually");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3, "two failures then one success");
    assert_eq!(requests.last().unwrap().body, b"[42]");
}

#[tokio::test]
async fn reopened_spool_drains_leftover_files_from_a_previous_run() {
    let dir = tempdir().unwrap();
    {
        let previous = Spool::open(dir.path(), 1000).unwrap();
        previous.write(b"[leftover]").unwrap();
    }

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let spool = Arc::new(Spool::open(dir.path(), 1000).unwrap());
    assert_eq!(spool.len().unwrap(), 1);

    let url = format!("{}/v1/events", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap());
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body, b"[leftover]");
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
    spool.write(b"[bad]").unwrap();

    let url = format!("{}/v1/events", server.uri());
    drain_sender(url, spool.clone()).run().await.unwrap();

    assert!(spool.is_empty().unwrap(), "poison batch removed from main queue");
    assert_eq!(spool.rejected_len().unwrap(), 1, "moved to dead-letter");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "4xx must not be retried");
}

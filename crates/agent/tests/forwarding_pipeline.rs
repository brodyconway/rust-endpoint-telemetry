use std::sync::Arc;
use std::time::Duration;

use agent::collector::{Collector, SyntheticCollector};
use agent::identity::Identity;
use agent::pipeline::{self, ForwardConfig};
use agent::sender::HttpConfig;
use agent::spool::Spool;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use protocol::TelemetryEvent;
use tempfile::tempdir;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn forwards_synthetic_events_signed_and_verifiable() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/events/batch"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let agent_id = Uuid::new_v4();
    let identity = Arc::new(Identity::generate(agent_id));
    let verifying_bytes: [u8; 32] = STANDARD
        .decode(identity.verifying_key_b64())
        .unwrap()
        .try_into()
        .unwrap();
    let verifying_key = VerifyingKey::from_bytes(&verifying_bytes).unwrap();

    let dir = tempdir().unwrap();
    let collector = Collector::Synthetic(SyntheticCollector::new(Some(250), agent_id));
    let config = ForwardConfig {
        spool_dir: dir.path().to_path_buf(),
        max_spool_batches: 10_000,
        http: HttpConfig {
            server_url: format!("{}/v1/events/batch", server.uri()),
            request_timeout: Duration::from_secs(5),
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
            idle_poll: Duration::from_millis(10),
        },
    };

    pipeline::run_forwarding(collector, config, identity).await.unwrap();

    let spool = Spool::open(dir.path(), 10_000).unwrap();
    assert!(spool.is_empty().unwrap(), "spool should be drained on exit");

    let requests = server.received_requests().await.unwrap();
    let mut events: Vec<TelemetryEvent> = Vec::new();
    for request in &requests {
        let signature_b64 = request.headers.get("x-signature").unwrap().to_str().unwrap();
        let sig_bytes: [u8; 64] = STANDARD.decode(signature_b64).unwrap().try_into().unwrap();
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&request.body, &signature)
            .expect("signature verifies over the compressed body");

        let request_agent = request.headers.get("x-agent-id").unwrap().to_str().unwrap();
        assert_eq!(request_agent, agent_id.to_string());

        let raw = zstd::decode_all(request.body.as_slice()).unwrap();
        let batch: Vec<TelemetryEvent> = serde_json::from_slice(&raw).unwrap();
        assert!(batch.len() <= 100 && !batch.is_empty());
        events.extend(batch);
    }

    assert_eq!(events.len(), 250, "all events delivered exactly once");
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.sequence_number, index as u64, "sequence gap at {index}");
    }
}

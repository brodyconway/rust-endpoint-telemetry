use std::os::unix::fs::PermissionsExt;

use agent::identity::Identity;
use protocol::enrollment::EnrollResponse;
use tempfile::tempdir;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn enrolls_persists_key_0600_and_agent_id() {
    let agent_id = Uuid::new_v4();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/agents/enroll"))
        .respond_with(ResponseTemplate::new(201).set_body_json(EnrollResponse { agent_id }))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    let client = reqwest::Client::new();

    let identity =
        Identity::load_or_enroll(dir.path(), &server.uri(), Some("secret"), &client)
            .await
            .unwrap();
    assert_eq!(identity.agent_id, agent_id);

    let key_path = dir.path().join("agent.key");
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "private key must be 0600");
    assert_eq!(std::fs::read(&key_path).unwrap().len(), 32);

    let reloaded = Identity::load_or_enroll(dir.path(), &server.uri(), None, &client)
        .await
        .unwrap();
    assert_eq!(reloaded.agent_id, agent_id, "second call loads without a token");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "enrollment happens only once");
}

use std::net::SocketAddr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use protocol::enrollment::{EnrollRequest, EnrollResponse};
use rand::rngs::OsRng;
use server::crypto::token_hash;
use sqlx::PgPool;

async fn spawn_server(pool: PgPool) -> SocketAddr {
    let app = server::app(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn request(token: &str) -> EnrollRequest {
    let key = SigningKey::generate(&mut OsRng);
    EnrollRequest {
        enrollment_token: token.to_string(),
        public_key: STANDARD.encode(key.verifying_key().to_bytes()),
        hostname: "host-1".to_string(),
        os: "linux".to_string(),
        kernel_version: "6.1.0".to_string(),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn enrollment_token_works_exactly_once(pool: PgPool) {
    sqlx::query("INSERT INTO enrollment_tokens (token_hash) VALUES ($1)")
        .bind(token_hash("bootstrap-secret"))
        .execute(&pool)
        .await
        .unwrap();

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/agents/enroll");
    let client = reqwest::Client::new();

    let first = client
        .post(&url)
        .json(&request("bootstrap-secret"))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status().as_u16(), 201, "first enrollment accepted");
    let body: EnrollResponse = first.json().await.unwrap();

    let used: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT used_by_agent FROM enrollment_tokens WHERE token_hash = $1")
            .bind(token_hash("bootstrap-secret"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        used,
        Some(body.agent_id),
        "token bound to the enrolled agent"
    );

    let second = client
        .post(&url)
        .json(&request("bootstrap-secret"))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status().as_u16(), 401, "reused token rejected");

    let agent_count: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(agent_count, 1, "failed enrollment did not create an agent");
}

#[sqlx::test(migrations = "../../migrations")]
async fn malformed_public_key_is_rejected(pool: PgPool) {
    sqlx::query("INSERT INTO enrollment_tokens (token_hash) VALUES ($1)")
        .bind(token_hash("bootstrap-secret"))
        .execute(&pool)
        .await
        .unwrap();

    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/agents/enroll");
    let client = reqwest::Client::new();

    let mut bad_request = request("bootstrap-secret");
    bad_request.public_key = STANDARD.encode(b"too-short");

    let response = client.post(&url).json(&bad_request).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 400);

    let agent_count: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        agent_count, 0,
        "malformed public_key must not create an agent"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_token_is_rejected(pool: PgPool) {
    let addr = spawn_server(pool.clone()).await;
    let url = format!("http://{addr}/v1/agents/enroll");
    let client = reqwest::Client::new();

    let response = client
        .post(&url)
        .json(&request("never-seeded"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);

    let agent_count: i64 = sqlx::query_scalar("SELECT count(*) FROM agents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(agent_count, 0);
}

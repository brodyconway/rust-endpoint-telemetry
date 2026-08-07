use std::net::SocketAddr;

use serde_json::json;
use sqlx::PgPool;

pub const ADMIN_USERNAME: &str = "admin@example.com";
pub const ADMIN_PASSWORD: &str = "hunter2-strong-passphrase";

pub async fn spawn_server(pool: PgPool) -> SocketAddr {
    let app = server::app(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

pub async fn login_client(pool: &PgPool, addr: SocketAddr) -> reqwest::Client {
    std::env::set_var("SESSION_COOKIE_SECURE", "false");
    server::seed_admin(pool, ADMIN_USERNAME, ADMIN_PASSWORD)
        .await
        .unwrap();

    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();

    let response = client
        .post(format!("http://{addr}/v1/auth/login"))
        .json(&json!({ "username": ADMIN_USERNAME, "password": ADMIN_PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200, "login should succeed");

    client
}

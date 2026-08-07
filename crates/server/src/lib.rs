pub mod crypto;
pub mod error;
pub mod models;
pub mod pagination;
pub mod routes;

use axum::Router;
use sqlx::PgPool;
use tokio::sync::broadcast;

use crate::models::AlertEvent;

const ALERT_CHANNEL_CAPACITY: usize = 256;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub alert_tx: broadcast::Sender<AlertEvent>,
}

pub fn app(pool: PgPool) -> Router {
    let (alert_tx, _) = broadcast::channel(ALERT_CHANNEL_CAPACITY);
    let state = AppState { pool, alert_tx };
    routes::router(state.clone()).with_state(state)
}

pub async fn seed_admin(pool: &PgPool, username: &str, password: &str) -> anyhow::Result<()> {
    let password_hash = crypto::hash_password(password)
        .map_err(|error| anyhow::anyhow!("failed to hash admin password: {error}"))?;

    sqlx::query(
        "INSERT INTO users (email, display_name, password_hash, role) \
         VALUES ($1, $1, $2, 'admin') \
         ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = 'admin'",
    )
    .bind(username)
    .bind(&password_hash)
    .execute(pool)
    .await?;

    Ok(())
}

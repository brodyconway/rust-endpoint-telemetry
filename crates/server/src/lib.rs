pub mod crypto;
pub mod error;
pub mod models;
pub mod pagination;
pub mod routes;

use axum::Router;
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
}

pub fn app(pool: PgPool) -> Router {
    routes::router().with_state(AppState { pool })
}

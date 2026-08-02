pub mod agents;
pub mod events;
pub mod health;

use axum::routing::{get, post};
use axum::Router;

use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/health", get(health::health))
        .route("/v1/agents/enroll", post(agents::enroll))
        .route("/v1/agents/heartbeat", post(agents::heartbeat))
        .route("/v1/agents", get(agents::list))
        .route("/v1/events/batch", post(events::ingest_batch))
        .route("/v1/events", get(events::list))
        .route("/v1/events/:id", get(events::get_one))
}

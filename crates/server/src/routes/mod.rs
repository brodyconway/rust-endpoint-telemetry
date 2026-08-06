pub mod agents;
pub mod alerts;
pub mod events;
pub mod health;
pub mod investigations;
pub mod rules;

use axum::routing::{get, post, put};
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
        .route("/v1/rules", post(rules::create).get(rules::list))
        .route("/v1/rules/:id", put(rules::update).delete(rules::delete))
        .route("/v1/alerts", get(alerts::list))
        .route("/v1/alerts/:id", get(alerts::get_one))
        .route(
            "/v1/investigations/:alert_id/timeline",
            get(investigations::timeline),
        )
        .route(
            "/v1/investigations/:alert_id/process-tree",
            get(investigations::process_tree),
        )
}

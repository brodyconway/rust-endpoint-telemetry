pub mod agents;
pub mod alerts;
pub mod auth;
pub mod events;
pub mod health;
pub mod investigations;
pub mod rules;
pub mod stats;
pub mod stream;

use axum::routing::{get, post, put};
use axum::{middleware, Router};

use crate::AppState;

pub fn router(state: AppState) -> Router<AppState> {
    let public = Router::new()
        .route("/v1/health", get(health::health))
        .route("/v1/agents/enroll", post(agents::enroll))
        .route("/v1/agents/heartbeat", post(agents::heartbeat))
        .route("/v1/events/batch", post(events::ingest_batch))
        .route("/v1/auth/login", post(auth::login));

    let protected = Router::new()
        .route("/v1/agents", get(agents::list))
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
        .route("/v1/stats/overview", get(stats::overview))
        .route("/v1/stream/alerts", get(stream::alerts))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/me", get(auth::me))
        .route_layer(middleware::from_fn_with_state(state, auth::require_session));

    public.merge(protected)
}

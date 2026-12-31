//! API route modules grouped by business domain.

pub mod auth;
pub mod dashboard;
pub mod defects;
pub mod projects;
pub mod reporting;
pub mod tasks;
pub mod users;
pub mod weekly;

use axum::Router;

use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(auth::router())
        .merge(users::router())
        .merge(projects::router())
        .merge(tasks::router())
        .merge(reporting::router())
        .merge(weekly::router())
        .merge(defects::router())
        .merge(dashboard::router())
}

//! `/events`: the audit log.

use axum::extract;
use axum::routing;

use super::Administrator;
use super::List;
use super::Paging;
use super::Problem;
use super::Time;
use crate::event;
use crate::server;

/// Returns the routes of the events.
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new().route("/events", routing::get(list))
}

/// An event.
#[derive(serde::Serialize)]
struct View {
    /// The id of the event.
    id: String,

    /// What happened.
    kind: String,

    /// Who did it, when that is known.
    actor: Option<String>,

    /// The name of who did it, when they are still there.
    actor_name: Option<String>,

    /// Whom or what it was done to.
    subject: Option<String>,

    /// The name of whom or what it was done to, when it is still there.
    subject_name: Option<String>,

    /// The address of the request.
    address: String,

    /// What else is known.
    details: serde_json::Value,

    /// When it happened.
    created_at: Time,
}

/// Describes an event.
impl From<event::Event> for View {
    fn from(event: event::Event) -> Self {
        Self {
            // Only `event::record` writes the column, and it writes an object.
            details: serde_json::from_str(&event.details).unwrap_or_default(),
            id: event.id,
            kind: event.kind,
            actor: event.actor,
            actor_name: event.actor_name,
            subject: event.subject,
            subject_name: event.subject_name,
            address: event.address,
            created_at: Time(event.created_at),
        }
    }
}

/// Which events a request asks for.
#[derive(serde::Deserialize)]
struct Query {
    /// The name of a kind.
    kind: Option<String>,

    /// The id of who did it.
    actor: Option<String>,

    /// The id of whom or what it was done to.
    subject: Option<String>,

    /// The first moment, as RFC 3339.
    since: Option<String>,

    /// The moment after the last one, as RFC 3339.
    until: Option<String>,
}

/// Reads a time from the query.
fn read_time(name: &str, text: &str) -> Result<i64, Problem> {
    let unreadable = || {
        let example = "2026-12-30T10:00:00Z";

        Problem::malformed(format!("{name} is not a time such as {example}"))
    };

    Time::parse(text).ok_or_else(unreadable)
}

/// Answers `GET /events`.
async fn list(
    _: Administrator,
    paging: Paging,
    extract::Query(query): extract::Query<Query>,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let since = query.since.as_deref().map(|text| read_time("since", text));
    let until = query.until.as_deref().map(|text| read_time("until", text));
    let filter = event::Filter {
        kind: query.kind,
        actor: query.actor,
        subject: query.subject,
        since: since.transpose()?,
        until: until.transpose()?,
    };
    let found = event::list(state.store(), &filter, &paging.page()).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

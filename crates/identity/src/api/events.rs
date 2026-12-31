//! `/events`: the audit log.

use axum::extract;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::List;
use super::Paging;
use super::Problem;
use super::Time;
use super::contract::Id;
use crate::event;
use crate::server;

/// Returns the routes of the events.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new().routes(routes!(list))
}

/// An event.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Event,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c42",
        "kind": "member_added",
        "actor": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d",
        "actor_name": "ada@example.com",
        "subject": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40",
        "subject_name": "Staff",
        "address": "203.0.113.7",
        "details": {"user_id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c43"},
        "created_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The id of the event.
    #[schema(value_type = Id)]
    id: String,

    /// What happened. New kinds are added over time, so expect ones you do not know.
    ///
    /// - Logins: `login_succeeded`, `login_failed`, `account_locked`, `logged_out`
    /// - Tokens: `tokens_granted` for a login or a client that acts for itself, not for a
    ///   refresh, `refresh_reused`, `consent_granted`, `consent_revoked`, `access_denied` for
    ///   a user whom a client does not let in, `device_approved`, `device_refused`
    /// - Users: `user_created`, `user_updated`, `user_deleted`, `link_issued`, `password_set`,
    ///   `session_revoked`, `factor_added`, `factor_removed`
    /// - Groups: `group_created`, `group_updated`, `group_deleted`, `member_added`,
    ///   `member_removed`
    /// - Clients: `client_created`, `client_updated`, `client_deleted`, `client_secret_rotated`
    /// - APIs: `api_created`, `api_updated`, `api_deleted`
    /// - Attributes: `attribute_created`, `attribute_updated`, `attribute_deleted`
    /// - Keys: `key_prepared`, `key_promoted`, `key_dropped`, `secrets_resealed`
    /// - Providers: `provider_created`, `provider_updated`, `provider_deleted`,
    ///   `connection_added`, `connection_removed`
    /// - Brand: `brand_updated`
    /// - Sign-up: `sign_up_updated`
    /// - Webhooks: `webhook_created`, `webhook_updated`, `webhook_deleted`,
    ///   `webhook_secret_rotated`, `webhook_disabled` when the receiver said that it is gone
    /// - Email: `email_sent`, `email_failed`
    kind: String,

    /// The id of the user or client who did it, or `null` when that is not known or nobody did.
    #[schema(required)]
    actor: Option<String>,

    /// The email address of that user or the name of that client, as it is now. It is `null`
    /// when nobody is
    /// known, and when they were deleted since.
    #[schema(required)]
    actor_name: Option<String>,

    /// The id of the user, client, group or key it was done to.
    #[schema(required)]
    subject: Option<String>,

    /// The same for the subject. A group has its name, and a key has none.
    #[schema(required)]
    subject_name: Option<String>,

    /// The IP address of the request, or an empty text.
    address: String,

    /// What else is known. It never holds a secret.
    #[schema(value_type = serde_json::Map<String, serde_json::Value>)]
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
#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct Query {
    /// Only events of this kind.
    #[param(example = "login_failed")]
    kind: Option<String>,

    /// Only what this user or client did, by its id.
    actor: Option<String>,

    /// Only what was done to this user, client, group or key, by its id.
    subject: Option<String>,

    /// Only events at or after this time.
    #[param(value_type = Option<Time>)]
    since: Option<String>,

    /// Only events before this time.
    #[param(value_type = Option<Time>)]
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

/// List the events
///
/// The newest first. An event is removed after `IDENTITY_EVENT_RETENTION`, which is 90
/// days unless the deployment says otherwise.
#[utoipa::path(
    get,
    path = "/events",
    operation_id = "listEvents",
    params(super::PagingQuery, Query),
    responses((status = 200, description = "A page of events.", body = List<View>)),
)]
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

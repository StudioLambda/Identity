//! `/webhooks`: the servers that hear what happens here.

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::List;
use super::Problem;
use super::Time;
use super::contract::Id;
use crate::change;
use crate::event;
use crate::server;
use crate::store;
use crate::webhook;

/// Returns the routes of the webhooks.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
        .routes(routes!(rotate_secret))
        .routes(routes!(test))
}

/// A webhook, without its secret.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Webhook,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c60",
        "name": "Chat",
        "address": "https://chat.example.com/hooks/identity",
        "events": ["account_locked", "user_created"],
        "enabled": true,
        "last_call_at": "2026-12-30T10:00:00Z",
        "last_call_status": 204,
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The id of the webhook.
    #[schema(value_type = Id)]
    id: String,

    /// What it is called.
    name: String,

    /// Where the calls go.
    #[schema(format = "uri")]
    address: String,

    /// The kinds of events it hears of, or `null` for all of them, also those that are added
    /// later.
    #[schema(required)]
    events: Option<Vec<String>>,

    /// Whether it is called. A receiver that answers 410 turns this off.
    enabled: bool,

    /// When it was called last, or `null`.
    #[schema(required, value_type = Option<String>, format = "date-time")]
    last_call_at: Option<Time>,

    /// The status it answered with then, or `null` when there was no answer. Every 2xx is a
    /// success.
    #[schema(required)]
    last_call_status: Option<i64>,

    /// When it was added.
    created_at: Time,

    /// When it changed last.
    updated_at: Time,
}

/// Describes a webhook.
impl From<webhook::Webhook> for View {
    fn from(webhook: webhook::Webhook) -> Self {
        Self {
            id: webhook.id,
            name: webhook.choices.name,
            address: webhook.choices.address,
            events: webhook.choices.events,
            enabled: webhook.choices.is_enabled,
            last_call_at: webhook.last_call_at.map(Time),
            last_call_status: webhook.last_call_status,
            created_at: Time(webhook.created_at),
            updated_at: Time(webhook.updated_at),
        }
    }
}

/// Returns a webhook that has to exist.
async fn existing(state: &server::State, id: &str) -> Result<webhook::Webhook, Problem> {
    let found = webhook::find(state.store(), id).await?;

    found.ok_or_else(Problem::not_found)
}

/// List the webhooks
///
/// All of them, in the order of their names.
#[utoipa::path(
    get,
    path = "/webhooks",
    operation_id = "listWebhooks",
    responses((status = 200, description = "Every webhook.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = webhook::all(state.store()).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(List::whole(views)))
}

/// The body that adds a webhook.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = WebhookCreate,
    example = json!({
        "name": "Chat",
        "address": "https://chat.example.com/hooks/identity",
        "events": ["account_locked", "user_created"]
    }),
)]
struct Create {
    /// What it is called.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// Where the calls go. `https`, or `http` in a network that the deployment allows.
    #[schema(format = "uri", max_length = 2048)]
    address: String,

    /// The kinds of events it hears of. All of them when it is left out or `null`, also those
    /// that are added later.
    #[schema(min_items = 1)]
    #[serde(default)]
    events: Option<Vec<String>>,

    /// Whether it is called. Yes when it is left out.
    #[schema(value_type = bool, required = false, default = true)]
    #[serde(default, deserialize_with = "super::present")]
    enabled: Option<bool>,
}

/// A webhook that was just added, with its secret.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = WebhookCreated,
    example = json!({
        "webhook": {
            "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c60",
            "name": "Chat",
            "address": "https://chat.example.com/hooks/identity",
            "events": ["account_locked", "user_created"],
            "enabled": true,
            "last_call_at": null,
            "last_call_status": null,
            "created_at": "2026-12-30T10:00:00Z",
            "updated_at": "2026-12-30T10:00:00Z"
        },
        "secret": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    }),
)]
struct CreatedView {
    /// The webhook.
    webhook: View,

    /// What its calls are signed with. The receiver checks them with it. It is not shown again.
    secret: String,
}

/// Add a webhook
///
/// Every event that it asks for is posted to it from then on, in the format of
/// [Standard Webhooks](https://www.standardwebhooks.com). A call that fails is tried again for a
/// day. The secret is in this response and nowhere else.
#[utoipa::path(
    post,
    path = "/webhooks",
    operation_id = "createWebhook",
    request_body = Create,
    responses(
        (status = 201, description = "The webhook that was added, with its secret.", body = CreatedView),
    ),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<CreatedView>), Problem> {
    let choices = webhook::Choices {
        name: body.name,
        address: body.address,
        events: body.events,
        is_enabled: body.enabled.unwrap_or(true),
    };
    let created = webhook::create(&state, choices, store::now()).await?;

    let entry = admin
        .event(event::Kind::WebhookCreated)
        .subject(created.webhook.id.as_str())
        .detail("name", created.webhook.choices.name.as_str());

    event::record(state.store(), entry).await;

    let view = CreatedView {
        secret: created.secret.expose(),
        webhook: created.webhook.into(),
    };

    Ok((http::StatusCode::CREATED, axum::Json(view)))
}

/// Read a webhook
#[utoipa::path(
    get,
    path = "/webhooks/{webhook_id}",
    operation_id = "getWebhook",
    responses((status = 200, description = "The webhook.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let webhook = existing(&state, &id).await?;

    Ok(axum::Json(webhook.into()))
}

/// The body that changes a webhook.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = WebhookUpdate, example = json!({"enabled": false}))]
struct Update {
    /// What it is called.
    #[schema(value_type = String, min_length = 1, max_length = 64)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,

    /// Where the calls go.
    #[schema(value_type = String, format = "uri", max_length = 2048)]
    #[serde(default, deserialize_with = "super::present")]
    address: Option<String>,

    /// The kinds of events it hears of, or `null` for all of them.
    #[schema(value_type = Option<Vec<String>>, min_items = 1)]
    #[serde(default)]
    events: change::Field<Vec<String>>,

    /// Whether it is called. The calls that still wait when it is turned off are dropped.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    enabled: Option<bool>,
}

/// Provides what the audit log and the store need of a change.
impl Update {
    /// Returns the names of the fields it has.
    fn fields(&self) -> Vec<String> {
        super::fields(&[
            ("name", self.name.is_some()),
            ("address", self.address.is_some()),
            ("events", self.events.is_change()),
            ("enabled", self.enabled.is_some()),
        ])
    }

    /// Puts the change over what was decided before.
    fn over(self, before: webhook::Choices) -> webhook::Choices {
        webhook::Choices {
            name: self.name.unwrap_or(before.name),
            address: self.address.unwrap_or(before.address),
            events: self.events.over(before.events),
            is_enabled: self.enabled.unwrap_or(before.is_enabled),
        }
    }
}

/// Change a webhook
///
/// It counts for the next event. A call that waits goes to the new address.
#[utoipa::path(
    patch,
    path = "/webhooks/{webhook_id}",
    operation_id = "updateWebhook",
    request_body = Update,
    responses((status = 200, description = "The webhook as it is now.", body = View)),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let webhook = existing(&state, &id).await?;
    let fields = body.fields();

    if fields.is_empty() {
        return Ok(axum::Json(webhook.into()));
    }

    let choices = body.over(webhook.choices.clone());
    let updated = webhook::update(&state, webhook, choices, store::now()).await?;
    let updated = updated.ok_or_else(Problem::not_found)?;

    let entry = admin.event(event::Kind::WebhookUpdated).subject(id);

    event::record(state.store(), entry.detail("fields", fields)).await;

    Ok(axum::Json(updated.into()))
}

/// Delete a webhook
///
/// The calls that still wait are dropped.
#[utoipa::path(
    delete,
    path = "/webhooks/{webhook_id}",
    operation_id = "deleteWebhook",
    responses((status = 204, description = "The webhook is gone.")),
)]
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    let webhook = existing(&state, &id).await?;

    if !webhook::delete(state.store(), &id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::WebhookDeleted)
        .subject(id)
        .detail("name", webhook.choices.name);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// The new secret of a webhook, in the one answer that has it.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = WebhookSecret,
    example = json!({"secret": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}),
)]
struct SecretView {
    /// It is not shown again.
    secret: String,
}

/// Replace the secret of a webhook
///
/// Calls are signed with both for a day, so the receiver has time to get the new one. The new one
/// is in this response and nowhere else.
#[utoipa::path(
    post,
    path = "/webhooks/{webhook_id}/secret",
    operation_id = "rotateWebhookSecret",
    responses((status = 200, description = "The new secret.", body = SecretView)),
)]
async fn rotate_secret(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<SecretView>, Problem> {
    let rotated = webhook::rotate_secret(&state, &id, store::now()).await?;
    let secret = rotated.ok_or_else(Problem::not_found)?;
    let entry = admin.event(event::Kind::WebhookSecretRotated).subject(id);

    event::record(state.store(), entry).await;

    Ok(axum::Json(SecretView {
        secret: secret.expose(),
    }))
}

/// What came of a test.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(as = WebhookTest, example = json!({"status": 204, "failure": null}))]
struct TrialView {
    /// The status it answered with, or `null` when there was no answer. Every 2xx is a success.
    #[schema(required)]
    status: Option<u16>,

    /// Why there was no answer, or `null`.
    #[schema(required)]
    failure: Option<String>,
}

/// Test a webhook
///
/// It is called once, right now, with a body of the type `test`, also when it is turned off.
#[utoipa::path(
    post,
    path = "/webhooks/{webhook_id}/test",
    operation_id = "testWebhook",
    responses((status = 200, description = "What came of the call.", body = TrialView)),
)]
async fn test(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<TrialView>, Problem> {
    let webhook = existing(&state, &id).await?;
    let trial = webhook::test(&state, &webhook).await?;

    Ok(axum::Json(TrialView {
        status: trial.status,
        failure: trial.failure,
    }))
}

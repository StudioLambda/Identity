//! `/providers`: the places that people can sign in with, and `connections`: whose account
//! there is whose.

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::List;
use super::Person;
use super::Problem;
use super::Time;
use super::account;
use super::contract::Conflict;
use super::contract::Id;
use super::contract::NotFound;
use super::factors;
use super::users;
use crate::connection;
use crate::event;
use crate::login;
use crate::outbound;
use crate::page;
use crate::provider;
use crate::server;
use crate::store;

/// Returns the routes of the providers and of the connections.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
        .routes(routes!(user_connections))
        .routes(routes!(remove_user_connection))
        .routes(routes!(own_providers))
        .routes(routes!(own_connections, connect))
        .routes(routes!(disconnect))
}

/// A provider that people can sign in with.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Provider,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50",
        "name": "Google",
        "kind": "openid",
        "issuer": "https://accounts.google.com",
        "client_id": "1234.apps.googleusercontent.com",
        "scopes": ["openid", "profile", "email"],
        "creates_users": true,
        "domains": ["example.com"],
        "trusts_email": false,
        "callback_url": "https://id.example.com/login/with/019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50/callback",
        "connections": 12,
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The id of the provider.
    #[schema(value_type = Id)]
    id: String,

    /// What the button on the login page says.
    name: String,

    /// How it is spoken to.
    kind: provider::Kind,

    /// Its issuer, or the address of a GitHub. It never changes.
    #[schema(format = "uri")]
    issuer: String,

    /// Who Identity is there.
    client_id: String,

    /// What it is asked for.
    scopes: Vec<String>,

    /// Whether somebody who has no account here gets one at their first login. They need an
    /// address that the provider has verified.
    creates_users: bool,

    /// The domains whose addresses get an account. None means all of them.
    domains: Vec<String>,

    /// Whether an address that the provider has verified finds the user with the same verified
    /// address here. It never finds an administrator.
    trusts_email: bool,

    /// The address to register at the provider as the redirect URI.
    #[schema(format = "uri")]
    callback_url: String,

    /// How many accounts there are connected to a user here. They go when the provider is
    /// deleted.
    #[schema(minimum = 0)]
    connections: i64,

    /// When it was added.
    created_at: Time,

    /// When it changed last.
    updated_at: Time,
}

/// Describes a provider, without its secret.
fn view(provider: provider::Provider, state: &server::State) -> View {
    View {
        callback_url: provider.callback_url(state.settings()),
        id: provider.id,
        name: provider.choices.name,
        kind: provider.kind,
        issuer: provider.issuer,
        client_id: provider.client_id,
        scopes: provider.choices.scopes,
        creates_users: provider.choices.creates_users,
        domains: provider.choices.domains,
        trusts_email: provider.choices.trusts_email,
        connections: provider.connections,
        created_at: Time(provider.created_at),
        updated_at: Time(provider.updated_at),
    }
}

/// Returns a provider that has to exist.
async fn existing(state: &server::State, id: &str) -> Result<provider::Provider, Problem> {
    let found = provider::find(state.store(), id).await?;

    found.ok_or_else(Problem::not_found)
}

/// List the providers
///
/// All of them, in the order of the buttons on the login page.
#[utoipa::path(
    get,
    path = "/providers",
    operation_id = "listProviders",
    responses((status = 200, description = "Every provider.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = provider::all(state.store()).await?;
    let views = found.into_iter().map(|one| view(one, &state)).collect();

    Ok(axum::Json(List::whole(views)))
}

/// The body that adds a provider.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ProviderCreate,
    example = json!({
        "name": "Google",
        "issuer": "https://accounts.google.com",
        "client_id": "1234.apps.googleusercontent.com",
        "client_secret": "GOCSPX-secret"
    }),
)]
struct Create {
    /// What the button on the login page says.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// How it is spoken to. `openid` when it is left out.
    #[schema(value_type = provider::Kind, required = false)]
    #[serde(default, deserialize_with = "super::present")]
    kind: Option<provider::Kind>,

    /// Its issuer. For `github` the address of a GitHub Enterprise Server, or nothing for
    /// `https://github.com`.
    #[schema(value_type = String, required = false, format = "uri")]
    #[serde(default, deserialize_with = "super::present")]
    issuer: Option<String>,

    /// Who Identity is there.
    #[schema(min_length = 1)]
    client_id: String,

    /// The secret of that client. No answer has it again.
    #[schema(min_length = 1, format = "password")]
    client_secret: String,

    /// What to ask it for. When it is left out, what a login needs.
    #[schema(value_type = Vec<String>, required = false)]
    #[serde(default, deserialize_with = "super::present")]
    scopes: Option<Vec<String>>,

    /// Whether somebody who has no account here gets one. No when it is left out.
    #[serde(default)]
    creates_users: bool,

    /// The domains whose addresses get an account. None means all of them.
    #[schema(required = false, max_items = 100)]
    #[serde(default)]
    domains: Vec<String>,

    /// Whether an address that the provider has verified finds the user who has it here. No
    /// when it is left out.
    #[serde(default)]
    trusts_email: bool,
}

/// Finds out whether a provider answers, and returns its issuer as it writes it itself.
async fn confirm_issuer(
    state: &server::State,
    kind: provider::Kind,
    issuer: Option<String>,
) -> Result<String, Problem> {
    let invalid = |reason: String| Problem::invalid("issuer", reason);

    match (kind, issuer) {
        (provider::Kind::Github, None) => Ok(provider::GITHUB.to_owned()),
        (provider::Kind::Github, Some(address)) => {
            let checked = outbound::check(&address, state.outbound().allows_http());

            checked.map_err(|error| invalid(error.to_string()))?;

            Ok(address.trim_end_matches('/').to_owned())
        }
        (provider::Kind::Openid, None) => Err(invalid("is required".to_owned())),
        (provider::Kind::Openid, Some(issuer)) => {
            let found = state.providers().discover(state.outbound(), issuer.trim());
            let document = found
                .await
                .map_err(|error| invalid(format!("does not answer as a provider: {error}")))?;

            Ok(document.issuer.clone())
        }
    }
}

/// Add a provider
///
/// Register Identity there first, and add the provider with the id and the secret that it gives
/// you. Then register the `callback_url` of the answer there. An `OpenID` Connect provider is asked
/// for its configuration, so a wrong issuer fails here and not at a login.
#[utoipa::path(
    post,
    path = "/providers",
    operation_id = "createProvider",
    request_body = Create,
    responses((status = 201, description = "The provider that was added.", body = View)),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<View>), Problem> {
    let kind = body.kind.unwrap_or(provider::Kind::Openid);
    let issuer = confirm_issuer(&state, kind, body.issuer).await?;
    let usual = provider::Choices::new(body.name, kind);

    let draft = provider::Draft {
        kind,
        issuer,
        client_id: body.client_id,
        client_secret: body.client_secret,
        choices: provider::Choices {
            scopes: body.scopes.unwrap_or(usual.scopes),
            creates_users: body.creates_users,
            domains: body.domains,
            trusts_email: body.trusts_email,
            name: usual.name,
        },
    };
    let created = provider::create(state.store(), state.settings(), draft, store::now()).await?;

    let entry = admin
        .event(event::Kind::ProviderCreated)
        .subject(created.id.as_str())
        .detail("name", created.choices.name.as_str())
        .detail("issuer", created.issuer.as_str());

    event::record(state.store(), entry).await;

    Ok((http::StatusCode::CREATED, axum::Json(view(created, &state))))
}

/// Read a provider
#[utoipa::path(
    get,
    path = "/providers/{provider_id}",
    operation_id = "getProvider",
    responses((status = 200, description = "The provider.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let provider = existing(&state, &id).await?;

    Ok(axum::Json(view(provider, &state)))
}

/// The body that changes a provider.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ProviderUpdate,
    example = json!({"creates_users": true, "domains": ["example.com"]}),
)]
struct Update {
    /// What the button on the login page says.
    #[schema(value_type = String, min_length = 1, max_length = 64)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,

    /// Who Identity is there.
    #[schema(value_type = String, min_length = 1)]
    #[serde(default, deserialize_with = "super::present")]
    client_id: Option<String>,

    /// The new secret of that client.
    #[schema(value_type = String, min_length = 1, format = "password")]
    #[serde(default, deserialize_with = "super::present")]
    client_secret: Option<String>,

    /// What to ask it for.
    #[schema(value_type = Vec<String>)]
    #[serde(default, deserialize_with = "super::present")]
    scopes: Option<Vec<String>>,

    /// Whether somebody who has no account here gets one.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    creates_users: Option<bool>,

    /// The domains whose addresses get an account. None means all of them.
    #[schema(value_type = Vec<String>, max_items = 100)]
    #[serde(default, deserialize_with = "super::present")]
    domains: Option<Vec<String>>,

    /// Whether an address that the provider has verified finds the user who has it here.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    trusts_email: Option<bool>,
}

/// Provides what the audit log and the store need of a change.
impl Update {
    /// Returns the names of the fields it has.
    fn fields(&self) -> Vec<String> {
        super::fields(&[
            ("name", self.name.is_some()),
            ("client_id", self.client_id.is_some()),
            ("client_secret", self.client_secret.is_some()),
            ("scopes", self.scopes.is_some()),
            ("creates_users", self.creates_users.is_some()),
            ("domains", self.domains.is_some()),
            ("trusts_email", self.trusts_email.is_some()),
        ])
    }

    /// Puts the change over what was decided before.
    fn over(self, before: provider::Choices) -> provider::Changes {
        provider::Changes {
            client_id: self.client_id,
            client_secret: self.client_secret,
            choices: Some(provider::Choices {
                name: self.name.unwrap_or(before.name),
                scopes: self.scopes.unwrap_or(before.scopes),
                creates_users: self.creates_users.unwrap_or(before.creates_users),
                domains: self.domains.unwrap_or(before.domains),
                trusts_email: self.trusts_email.unwrap_or(before.trusts_email),
            }),
        }
    }
}

/// Change a provider
///
/// It works from the next login on. The issuer cannot change, because the people of another one
/// are others: add that one instead.
#[utoipa::path(
    patch,
    path = "/providers/{provider_id}",
    operation_id = "updateProvider",
    request_body = Update,
    responses((status = 200, description = "The provider as it is now.", body = View)),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let provider = existing(&state, &id).await?;
    let fields = body.fields();

    if fields.is_empty() {
        return Ok(axum::Json(view(provider, &state)));
    }

    let changes = body.over(provider.choices.clone());
    let (store, settings) = (state.store(), state.settings());
    let updated = provider::update(store, settings, provider, changes, store::now()).await?;
    let updated = updated.ok_or_else(Problem::not_found)?;

    let entry = admin.event(event::Kind::ProviderUpdated).subject(id);

    event::record(store, entry.detail("fields", fields)).await;

    Ok(axum::Json(view(updated, &state)))
}

/// Delete a provider
///
/// Every connection to it goes too. Whoever has no other way to sign in needs a link from an
/// administrator, or a new password by email. Sessions stay.
#[utoipa::path(
    delete,
    path = "/providers/{provider_id}",
    operation_id = "deleteProvider",
    responses((status = 204, description = "The provider is gone.")),
)]
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    let provider = existing(&state, &id).await?;

    if !provider::delete(state.store(), &id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::ProviderDeleted)
        .subject(id)
        .detail("name", provider.choices.name)
        .detail("connections", provider.connections);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// An account at a provider that signs a user in.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Connection,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c51",
        "provider_id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50",
        "provider_name": "Google",
        "label": "ada@example.com",
        "created_at": "2026-12-30T10:00:00Z",
        "last_used_at": null
    }),
)]
struct ConnectionView {
    /// The id of the connection.
    #[schema(value_type = Id)]
    id: String,

    /// The id of the provider.
    #[schema(value_type = Id)]
    provider_id: String,

    /// The name of the provider.
    provider_name: String,

    /// The address or the name of the account there, as it was when it was connected.
    label: String,

    /// When it was connected.
    created_at: Time,

    /// When it signed the user in last, or `null`.
    #[schema(required, value_type = Option<String>, format = "date-time")]
    last_used_at: Option<Time>,
}

/// Describes a connection.
impl From<connection::Connection> for ConnectionView {
    fn from(connection: connection::Connection) -> Self {
        Self {
            id: connection.id,
            provider_id: connection.provider_id,
            provider_name: connection.provider_name,
            label: connection.label,
            created_at: Time(connection.created_at),
            last_used_at: connection.last_used_at.map(Time),
        }
    }
}

/// Returns the connections of a user as an answer.
async fn connections_of(
    state: &server::State,
    user_id: &str,
) -> Result<axum::Json<List<ConnectionView>>, Problem> {
    let found = connection::list(state.store(), user_id).await?;
    let views = found.into_iter().map(ConnectionView::from).collect();

    Ok(axum::Json(List::whole(views)))
}

/// List the connections of a user
///
/// The accounts at providers that sign them in.
#[utoipa::path(
    get,
    path = "/users/{user_id}/connections",
    operation_id = "listUserConnections",
    responses(
        (status = 200, description = "Every connection of the user.", body = List<ConnectionView>),
    ),
)]
async fn user_connections(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<ConnectionView>>, Problem> {
    let user = users::existing(&state, &id).await?;

    connections_of(&state, &user.id).await
}

/// The ids in the address of a connection of a user.
#[derive(serde::Deserialize)]
struct ConnectionPath {
    /// The id of the user.
    user_id: String,

    /// The id of the connection.
    connection_id: String,
}

/// Remove a connection of a user
///
/// The account does not sign them in any more. It works for the last way in too: send the user a
/// link then. Their sessions stay.
#[utoipa::path(
    delete,
    path = "/users/{user_id}/connections/{connection_id}",
    operation_id = "removeUserConnection",
    responses((status = 204, description = "The connection is gone.")),
)]
async fn remove_user_connection(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<ConnectionPath>,
) -> Result<http::StatusCode, Problem> {
    if !connection::revoke(state.store(), &path.user_id, &path.connection_id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::ConnectionRemoved)
        .subject(path.user_id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// A provider that you can connect.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = AccountProvider,
    example = json!({"id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50", "name": "Google"}),
)]
struct ProviderName {
    /// The id of the provider.
    #[schema(value_type = Id)]
    id: String,

    /// Its name.
    name: String,
}

/// List the providers you can connect
#[utoipa::path(
    get,
    path = "/account/providers",
    operation_id = "listAccountProviders",
    responses((status = 200, description = "Every provider.", body = List<ProviderName>)),
)]
async fn own_providers(
    _: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<ProviderName>>, Problem> {
    let found = provider::all(state.store()).await?;
    let names = found.into_iter().map(|provider| ProviderName {
        id: provider.id,
        name: provider.choices.name,
    });

    Ok(axum::Json(List::whole(names.collect())))
}

/// List your connections
///
/// The accounts at providers that sign you in.
#[utoipa::path(
    get,
    path = "/account/connections",
    operation_id = "listConnections",
    responses(
        (status = 200, description = "Every connection of the account.", body = List<ConnectionView>),
    ),
)]
async fn own_connections(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<ConnectionView>>, Problem> {
    connections_of(&state, &person.user.id).await
}

/// The body that starts a connection.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    example = json!({
        "provider_id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50",
        "current_password": "correct horse battery",
        "return_to": "/console/account"
    }),
)]
struct ConnectionCreate {
    /// The provider to connect.
    #[schema(value_type = Id)]
    provider_id: String,

    /// The password the account has now. An account without one leaves it out.
    #[schema(format = "password", value_type = String)]
    #[serde(default)]
    current_password: Option<String>,

    /// Where the browser goes afterwards: a path on this server. The login page when it is left
    /// out.
    #[schema(value_type = String)]
    #[serde(default)]
    return_to: Option<String>,
}

/// Where the browser goes to connect an account.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    example = json!({
        "url": "https://id.example.com/login/with/019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c50?ticket=c2VhbGVk"
    }),
)]
struct ConnectionStart {
    /// The address to open in the browser that you are signed in with. It works for five
    /// minutes.
    #[schema(format = "uri")]
    url: String,
}

/// Connect an account at a provider
///
/// The answer is an address for the browser that this token belongs to. It leads to the provider
/// and back, and from then on the account there signs you in. A wrong password counts as a failed
/// login.
#[utoipa::path(
    post,
    path = "/account/connections",
    operation_id = "startConnection",
    request_body = ConnectionCreate,
    responses(
        (status = 201, description = "Where to send the browser.", body = ConnectionStart),
        (status = 404, response = NotFound),
    ),
)]
async fn connect(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<ConnectionCreate>,
) -> Result<(http::StatusCode, axum::Json<ConnectionStart>), Problem> {
    let return_to = body.return_to.unwrap_or_default();

    if !return_to.is_empty() && page::local_destination(&return_to).is_none() {
        return Err(Problem::invalid(
            "return_to",
            "must be a path on this server",
        ));
    }

    if return_to.len() > 512 {
        return Err(Problem::invalid(
            "return_to",
            "has more than 512 characters",
        ));
    }

    factors::check_factor_change(&state, &person).await?;
    account::reauthenticate(&state, &person, body.current_password.as_deref()).await?;

    let provider = existing(&state, &body.provider_id).await?;
    let settings = state.settings();
    let url = login::federated::connect_url(settings, &provider, &person.session, &return_to)?;

    Ok((
        http::StatusCode::CREATED,
        axum::Json(ConnectionStart { url }),
    ))
}

/// Remove a connection
///
/// The account at the provider does not sign you in any more. The last way to sign in cannot be
/// removed.
#[utoipa::path(
    delete,
    path = "/account/connections/{connection_id}",
    operation_id = "removeConnection",
    responses(
        (status = 204, description = "The connection is gone."),
        (status = 409, response = Conflict),
    ),
)]
async fn disconnect(
    person: Person,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    match connection::remove(state.store(), &person.user.id, &id).await? {
        connection::Removal::Removed => {}
        connection::Removal::NotFound => return Err(Problem::not_found()),
        connection::Removal::LastWayIn => {
            return Err(Problem::conflict(
                "it is the only way to sign in to this account",
            ));
        }
    }

    event::record(state.store(), person.event(event::Kind::ConnectionRemoved)).await;

    Ok(http::StatusCode::NO_CONTENT)
}

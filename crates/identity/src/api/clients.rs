//! `/clients`: the applications that sign people in or act for themselves.

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::List;
use super::Paging;
use super::Problem;
use super::Time;
use super::contract::Conflict;
use super::contract::Id;
use super::contract::Scope;
use super::contract::Uri;
use crate::change;
use crate::client;
use crate::event;
use crate::key;
use crate::outbound;
use crate::server;
use crate::store;

/// Returns the routes of the clients.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(show, update, remove))
        .routes(routes!(rotate_secret))
        .routes(routes!(end_old_secret))
}

/// A client, without its secret or a trace of it.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Client,
    example = json!({
        "id": "wiki",
        "registered": true,
        "name": "Wiki",
        "kind": "confidential",
        "redirect_uris": ["https://wiki.example.com/callback"],
        "post_logout_redirect_uris": ["https://wiki.example.com/"],
        "backchannel_logout_uri": "https://wiki.example.com/logged-out",
        "scopes": ["openid", "profile", "email"],
        "grants": ["authorization_code", "refresh_token"],
        "signing_algorithm": "ES256",
        "trusted": true,
        "requires_second_factor": false,
        "groups": ["019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40"],
        "old_secret_expires_at": null,
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
pub(super) struct View {
    /// 1 to 64 letters, digits, `-`, `_` or `.`. For a client that nobody registered it is the
    /// address of the document that describes it.
    #[schema(examples("wiki"))]
    pub(super) id: String,

    /// Whether an administrator registered it. One that nobody registered only appears with the
    /// setting `IDENTITY_CLIENT_METADATA_HOSTS`: its document says what it is, and only `groups`
    /// and `requires_second_factor` can change.
    registered: bool,

    /// What the consent page shows.
    name: String,

    /// `confidential` keeps a secret on a server. `public` runs where users can read it, such
    /// as a browser or a phone.
    #[schema(value_type = client::Kind)]
    kind: &'static str,

    /// Compared character by character. `https` only, except for a loopback address, whose
    /// port may then differ.
    #[schema(value_type = Vec<Uri>)]
    redirect_uris: Vec<String>,

    /// Where a logout may send the browser, under the rules of `redirect_uris`.
    #[schema(value_type = Vec<Uri>)]
    post_logout_redirect_uris: Vec<String>,

    /// Where Identity tells it that a session it had a login in has ended (`OpenID` Connect
    /// Back-Channel Logout), or `null`.
    #[schema(value_type = Option<Uri>, required)]
    backchannel_logout_uri: Option<String>,

    /// The scopes the client may ask for.
    #[schema(value_type = Vec<Scope>)]
    scopes: Vec<String>,

    /// How it may get tokens.
    #[schema(value_type = Vec<client::Grant>)]
    grants: Vec<&'static str>,

    /// The JOSE name of the algorithm its tokens are signed with.
    #[schema(value_type = key::Algorithm)]
    signing_algorithm: &'static str,

    /// Whether users are signed in without being asked for consent.
    trusted: bool,

    /// Whether a login for it needs a second factor.
    requires_second_factor: bool,

    /// The groups whose members may use it, or `null` when everyone may. An empty list lets in
    /// nobody, which is also what is left when its last group is deleted.
    #[schema(value_type = Option<Vec<Id>>, required)]
    groups: Option<Vec<String>>,

    /// When the secret before the current one stops working, or `null` when only one works.
    #[schema(required, value_type = Option<String>, format = "date-time")]
    old_secret_expires_at: Option<Time>,

    /// When it was registered.
    created_at: Time,

    /// When it changed last.
    updated_at: Time,
}

/// Describes a client.
impl From<client::Client> for View {
    fn from(client: client::Client) -> Self {
        Self {
            old_secret_expires_at: client.old_secret_expiry(store::now()).map(Time),
            registered: client.is_registered(),
            id: client.id,
            name: client.name,
            kind: client.kind.as_str(),
            redirect_uris: client.redirect_uris,
            post_logout_redirect_uris: client.post_logout_redirect_uris,
            backchannel_logout_uri: client.backchannel_logout_uri,
            scopes: client.scopes,
            grants: client.grants.iter().map(|grant| grant.as_str()).collect(),
            signing_algorithm: client.signing_algorithm.as_str(),
            trusted: client.trusted,
            requires_second_factor: client.requires_second_factor,
            groups: client.groups,
            created_at: Time(client.created_at),
            updated_at: Time(client.updated_at),
        }
    }
}

/// Reads the names of grant types.
fn read_grants(names: &[String]) -> Result<Vec<client::Grant>, Problem> {
    let read = names.iter().enumerate().map(|(index, name)| {
        let unknown = || Problem::invalid(format!("grants/{index}"), "is not a grant type");

        client::Grant::parse(name).ok_or_else(unknown)
    });

    read.collect()
}

/// Reads the JOSE name of an algorithm.
fn read_algorithm(name: &str) -> Result<key::Algorithm, Problem> {
    let unknown = || Problem::invalid("signing_algorithm", "must be ES256 or RS256");

    key::Algorithm::parse(name).ok_or_else(unknown)
}

/// The lists of a request, to find the entry that breaks a rule.
struct Lists {
    /// The redirect addresses.
    redirect_uris: Vec<String>,

    /// The addresses for a logout.
    post_logout_redirect_uris: Vec<String>,

    /// The scopes.
    scopes: Vec<String>,

    /// The ids of the groups.
    groups: Vec<String>,
}

/// Provides naming the field at fault.
impl Lists {
    /// Turns an error of the client rules into a problem that names the field.
    fn explain(&self, error: &client::Error) -> Problem {
        let words = error.to_string();

        match error {
            client::Error::InvalidId => Problem::invalid("id", words),
            client::Error::InvalidName => Problem::invalid("name", words),
            client::Error::IdTaken | client::Error::Unregistered => Problem::conflict(words),
            client::Error::InvalidUri(cause) => Problem::invalid(self.uri(&cause.uri), words),
            client::Error::InvalidLogoutUri(_) => Problem::invalid("backchannel_logout_uri", words),
            client::Error::UnknownScope(scope) => {
                Problem::invalid(entry("scopes", &self.scopes, scope), words)
            }
            client::Error::UnknownGroup(id) => {
                Problem::invalid(entry("groups", &self.groups, id), words)
            }
            client::Error::InvalidGrants(_) => Problem::invalid("grants", words),
            _ => Problem::fault(error),
        }
    }

    /// Names the entry of the two lists of addresses that holds `uri`.
    fn uri(&self, uri: &str) -> String {
        if self.redirect_uris.iter().any(|entry| entry == uri) {
            return entry("redirect_uris", &self.redirect_uris, uri);
        }

        entry(
            "post_logout_redirect_uris",
            &self.post_logout_redirect_uris,
            uri,
        )
    }
}

/// Checks that this deployment can call the address for the end of a session.
fn check_logout_uri(state: &server::State, uri: Option<&str>) -> Result<(), Problem> {
    let Some(uri) = uri else {
        return Ok(());
    };

    outbound::check(uri, state.outbound().allows_http())
        .map(|_| ())
        .map_err(|error| Problem::invalid("backchannel_logout_uri", error.to_string()))
}

/// Names an entry of a list as `field/index`.
fn entry(field: &str, entries: &[String], value: &str) -> String {
    let index = entries.iter().position(|entry| entry == value);

    index.map_or_else(|| field.to_owned(), |index| format!("{field}/{index}"))
}

/// Returns a client that has to exist.
async fn existing(state: &server::State, id: &str) -> Result<client::Client, Problem> {
    let found = client::find(state.store(), id).await?;

    found.ok_or_else(Problem::not_found)
}

/// Which clients a list shows.
#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct Filter {
    /// Only the clients that an administrator registered, or with `false` only the others.
    registered: Option<bool>,
}

/// List the clients
///
/// In the order of their ids.
#[utoipa::path(
    get,
    path = "/clients",
    operation_id = "listClients",
    params(super::PagingQuery, Filter),
    responses((status = 200, description = "A page of clients.", body = List<View>)),
)]
async fn list(
    _: Administrator,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
    extract::Query(filter): extract::Query<Filter>,
) -> Result<axum::Json<List<View>>, Problem> {
    let found = client::list(state.store(), &paging.page(), filter.registered).await?;
    let views = found.into_iter().map(View::from).collect();

    Ok(axum::Json(paging.list(views, |view| &view.id)))
}

/// The body that registers a client.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ClientCreate,
    example = json!({
        "id": "wiki",
        "name": "Wiki",
        "kind": "confidential",
        "redirect_uris": ["https://wiki.example.com/callback"],
        "scopes": ["openid", "profile", "email"],
        "grants": ["authorization_code", "refresh_token"],
        "trusted": true
    }),
)]
struct Create {
    /// Made by the server when it is left out.
    #[schema(value_type = String, pattern = r"^[A-Za-z0-9._-]{1,64}$", examples("wiki"))]
    #[serde(default, deserialize_with = "super::present")]
    id: Option<String>,

    /// What the consent page shows.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// `confidential` keeps a secret on a server. `public` runs where users can read it, such
    /// as a browser or a phone.
    #[schema(value_type = client::Kind)]
    kind: String,

    /// Compared character by character. `https` only, except for a loopback address, whose
    /// port may then differ.
    #[schema(value_type = Vec<Uri>)]
    #[serde(default)]
    redirect_uris: Vec<String>,

    /// Where a logout may send the browser, under the rules of `redirect_uris`.
    #[schema(value_type = Vec<Uri>)]
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,

    /// Where Identity tells it that a session it had a login in has ended (`OpenID` Connect
    /// Back-Channel Logout). `https`, or `http` for a confidential client in a network that the
    /// deployment allows.
    #[schema(value_type = Option<Uri>)]
    #[serde(default)]
    backchannel_logout_uri: Option<String>,

    /// The scopes the client may ask for.
    #[schema(value_type = Vec<Scope>)]
    #[serde(default)]
    scopes: Vec<String>,

    /// How it may get tokens.
    #[schema(value_type = Vec<client::Grant>)]
    #[serde(default)]
    grants: Vec<String>,

    /// The JOSE name of the algorithm of its tokens.
    #[schema(value_type = key::Algorithm, default = "ES256")]
    #[serde(default, deserialize_with = "super::present")]
    signing_algorithm: Option<String>,

    /// Whether its users are not asked for consent.
    #[schema(default = false)]
    #[serde(default)]
    trusted: bool,

    /// Whether a login for it needs a second factor. Somebody who has none sets one up during
    /// the login.
    #[schema(default = false)]
    #[serde(default)]
    requires_second_factor: bool,

    /// The groups whose members may use it. Everyone may when it is `null` or left out, and
    /// nobody when it is empty. An administrator may always use the console.
    #[schema(value_type = Option<Vec<Id>>)]
    #[serde(default)]
    groups: Option<Vec<String>>,
}

/// A client that was just registered, with its secret.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = ClientCreated,
    example = json!({
        "client": {
            "id": "wiki",
            "registered": true,
            "name": "Wiki",
            "kind": "confidential",
            "redirect_uris": ["https://wiki.example.com/callback"],
            "post_logout_redirect_uris": [],
            "backchannel_logout_uri": null,
            "scopes": ["openid", "profile", "email"],
            "grants": ["authorization_code", "refresh_token"],
            "signing_algorithm": "ES256",
            "trusted": true,
            "requires_second_factor": false,
            "groups": null,
            "old_secret_expires_at": null,
            "created_at": "2026-12-30T10:00:00Z",
            "updated_at": "2026-12-30T10:00:00Z"
        },
        "secret": "q2Xv0c5l3m8Yb1Zt7Rk4Nw9Js6Pd2Hf5Gg8Vx1Cz3Bn"
    }),
)]
struct CreatedView {
    /// The client.
    client: View,

    /// The secret, or `null` for a public client. It is not shown again.
    #[schema(required)]
    secret: Option<String>,
}

/// Turns the body of a registration into a draft.
fn draft_of(body: Create) -> Result<(client::Draft, Lists), Problem> {
    let Some(kind) = client::Kind::parse(&body.kind) else {
        return Err(Problem::invalid("kind", "must be confidential or public"));
    };

    let algorithm = body.signing_algorithm.as_deref().map(read_algorithm);
    let mut draft = client::Draft::new(body.name, kind)
        .signing_algorithm(algorithm.transpose()?.unwrap_or(key::Algorithm::Es256))
        .trusted(body.trusted)
        .requires_second_factor(body.requires_second_factor);
    let lists = Lists {
        redirect_uris: body.redirect_uris,
        post_logout_redirect_uris: body.post_logout_redirect_uris,
        scopes: body.scopes,
        groups: body.groups.clone().unwrap_or_default(),
    };

    if let Some(id) = body.id {
        draft = draft.id(id);
    }

    if let Some(uri) = body.backchannel_logout_uri {
        draft = draft.backchannel_logout_uri(uri);
    }

    if let Some(groups) = body.groups {
        draft = draft.groups(groups);
    }

    draft = read_grants(&body.grants)?
        .into_iter()
        .fold(draft, client::Draft::grant);
    draft = lists.scopes.iter().fold(draft, client::Draft::scope);
    draft = lists
        .redirect_uris
        .iter()
        .fold(draft, client::Draft::redirect_uri);
    draft = lists
        .post_logout_redirect_uris
        .iter()
        .fold(draft, client::Draft::post_logout_redirect_uri);

    Ok((draft, lists))
}

/// Register a client
///
/// A confidential client gets a secret, which is in this response and nowhere else. A
/// public client has none.
#[utoipa::path(
    post,
    path = "/clients",
    operation_id = "createClient",
    request_body = Create,
    responses(
        (status = 201, description = "The client that was registered, with its secret.", body = CreatedView),
        (status = 409, response = Conflict),
    ),
)]
async fn create(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    Body(body): Body<Create>,
) -> Result<(http::StatusCode, axum::Json<CreatedView>), Problem> {
    check_logout_uri(&state, body.backchannel_logout_uri.as_deref())?;

    let (draft, lists) = draft_of(body)?;
    let created = client::create(state.store(), &draft, store::now())
        .await
        .map_err(|error| lists.explain(&error))?;

    let entry = admin
        .event(event::Kind::ClientCreated)
        .subject(created.client.id.as_str());

    event::record(state.store(), entry).await;

    let view = CreatedView {
        client: created.client.into(),
        secret: created.secret.map(|secret| secret.expose().to_owned()),
    };

    Ok((http::StatusCode::CREATED, axum::Json(view)))
}

/// Read a client
#[utoipa::path(
    get,
    path = "/clients/{client_id}",
    operation_id = "getClient",
    responses((status = 200, description = "The client, without its secret.", body = View)),
)]
async fn show(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<View>, Problem> {
    let client = existing(&state, &id).await?;

    Ok(axum::Json(client.into()))
}

/// The body that changes a client. A field that is left out stays as it is, and a list
/// replaces the one before it.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    as = ClientUpdate,
    example = json!({
        "redirect_uris": [
            "https://wiki.example.com/callback",
            "https://wiki.example.com/callback2"
        ]
    }),
)]
struct Update {
    /// What the consent page shows.
    #[schema(value_type = String, min_length = 1, max_length = 64)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,

    /// Compared character by character. `https` only, except for a loopback address, whose
    /// port may then differ.
    #[schema(value_type = Vec<Uri>)]
    #[serde(default, deserialize_with = "super::present")]
    redirect_uris: Option<Vec<String>>,

    /// Where a logout may send the browser, under the rules of `redirect_uris`.
    #[schema(value_type = Vec<Uri>)]
    #[serde(default, deserialize_with = "super::present")]
    post_logout_redirect_uris: Option<Vec<String>>,

    /// Where Identity tells it that a session it had a login in has ended, or `null` to stop
    /// that.
    #[schema(value_type = Option<Uri>)]
    #[serde(default)]
    backchannel_logout_uri: change::Field<String>,

    /// The scopes the client may ask for.
    #[schema(value_type = Vec<Scope>)]
    #[serde(default, deserialize_with = "super::present")]
    scopes: Option<Vec<String>>,

    /// How it may get tokens.
    #[schema(value_type = Vec<client::Grant>)]
    #[serde(default, deserialize_with = "super::present")]
    grants: Option<Vec<String>>,

    /// The JOSE name of the algorithm of its tokens.
    #[schema(value_type = key::Algorithm)]
    #[serde(default, deserialize_with = "super::present")]
    signing_algorithm: Option<String>,

    /// Whether its users are not asked for consent.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    trusted: Option<bool>,

    /// Whether a login for it needs a second factor. It counts for whoever is signed in too:
    /// without one, an app gets no new tokens until the next login.
    #[schema(value_type = bool)]
    #[serde(default, deserialize_with = "super::present")]
    requires_second_factor: Option<bool>,

    /// The groups whose members may use it, or `null` to let everyone in. An empty list lets
    /// in nobody. Whoever loses access gets no new tokens, and the ones they have expire
    /// within minutes.
    #[schema(value_type = Option<Vec<Id>>)]
    #[serde(default)]
    groups: change::Field<Vec<String>>,
}

/// Change a client
///
/// The id and the kind never change. A list replaces the one before it.
#[utoipa::path(
    patch,
    path = "/clients/{client_id}",
    operation_id = "updateClient",
    request_body = Update,
    responses((status = 200, description = "The client as it is now.", body = View)),
)]
async fn update(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(body): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    if let change::Field::Set(uri) = &body.backchannel_logout_uri {
        check_logout_uri(&state, Some(uri))?;
    }

    let lists = Lists {
        redirect_uris: body.redirect_uris.clone().unwrap_or_default(),
        post_logout_redirect_uris: body.post_logout_redirect_uris.clone().unwrap_or_default(),
        scopes: body.scopes.clone().unwrap_or_default(),
        groups: body.groups.clone().into_value().unwrap_or_default(),
    };
    let fields = super::fields(&[
        ("name", body.name.is_some()),
        ("redirect_uris", body.redirect_uris.is_some()),
        (
            "post_logout_redirect_uris",
            body.post_logout_redirect_uris.is_some(),
        ),
        (
            "backchannel_logout_uri",
            body.backchannel_logout_uri.is_change(),
        ),
        ("scopes", body.scopes.is_some()),
        ("grants", body.grants.is_some()),
        ("signing_algorithm", body.signing_algorithm.is_some()),
        ("trusted", body.trusted.is_some()),
        (
            "requires_second_factor",
            body.requires_second_factor.is_some(),
        ),
        ("groups", body.groups.is_change()),
    ]);
    let algorithm = body.signing_algorithm.as_deref().map(read_algorithm);
    let changes = client::Changes {
        name: body.name,
        redirect_uris: body.redirect_uris,
        post_logout_redirect_uris: body.post_logout_redirect_uris,
        backchannel_logout_uri: body.backchannel_logout_uri,
        scopes: body.scopes,
        grants: body.grants.as_deref().map(read_grants).transpose()?,
        signing_algorithm: algorithm.transpose()?,
        trusted: body.trusted,
        requires_second_factor: body.requires_second_factor,
        groups: body.groups,
    };
    let updated = client::update(state.store(), &id, &changes, store::now()).await;
    let client = updated
        .map_err(|error| lists.explain(&error))?
        .ok_or_else(Problem::not_found)?;

    let entry = admin
        .event(event::Kind::ClientUpdated)
        .subject(id)
        .detail("fields", fields);

    event::record(state.store(), entry).await;

    Ok(axum::Json(client.into()))
}

/// Delete a client
///
/// Its codes, refresh tokens and consents go with it. It cannot be undone.
#[utoipa::path(
    delete,
    path = "/clients/{client_id}",
    operation_id = "deleteClient",
    responses((status = 204, description = "The client is gone.")),
)]
async fn remove(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    if !client::delete(state.store(), &id).await? {
        return Err(Problem::not_found());
    }

    let entry = admin.event(event::Kind::ClientDeleted).subject(id);

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// A secret, in the one answer that has it.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = ClientSecret,
    example = json!({"secret": "q2Xv0c5l3m8Yb1Zt7Rk4Nw9Js6Pd2Hf5Gg8Vx1Cz3Bn"}),
)]
struct SecretView {
    /// It is not shown again.
    secret: String,
}

/// The body that replaces a secret.
#[derive(Default, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ClientSecretCreate, example = json!({"keep_old_for": 3600}))]
struct SecretCreate {
    /// How many seconds the old secret goes on working, so that every copy of a service has
    /// time to get the new one. Leave it at 0 when the old one may have leaked.
    #[schema(minimum = 0, maximum = 604_800, default = 0)]
    #[serde(default)]
    keep_old_for: i64,
}

/// Replace the secret of a client
///
/// The old secret stops working at once, unless the body says to keep it for a while. The
/// one before it always stops. The new one is in this response and nowhere else. A public
/// client has no secret to replace.
#[utoipa::path(
    post,
    path = "/clients/{client_id}/secret",
    operation_id = "rotateClientSecret",
    request_body = Option<SecretCreate>,
    responses(
        (status = 200, description = "The new secret.", body = SecretView),
        (status = 409, response = Conflict),
    ),
)]
async fn rotate_secret(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    body: Option<Body<SecretCreate>>,
) -> Result<axum::Json<SecretView>, Problem> {
    let keep_old_for = body.map_or(0, |Body(body)| body.keep_old_for);

    if !(0..=client::LONGEST_OLD_SECRET).contains(&keep_old_for) {
        return Err(Problem::invalid(
            "keep_old_for",
            "must be from 0 to 604800 seconds, which is seven days",
        ));
    }

    existing(&state, &id).await?;

    let rotated = client::rotate_secret(state.store(), &id, keep_old_for, store::now()).await?;

    let Some(secret) = rotated else {
        return Err(Problem::conflict("a public client has no secret"));
    };

    let entry = admin
        .event(event::Kind::ClientSecretRotated)
        .subject(id)
        .detail("keep_old_for", keep_old_for);

    event::record(state.store(), entry).await;

    Ok(axum::Json(SecretView {
        secret: secret.expose().to_owned(),
    }))
}

/// End the old secret of a client
///
/// For a secret that was replaced and kept for a while, once every copy of the service has the
/// new one. Doing it again changes nothing.
#[utoipa::path(
    delete,
    path = "/clients/{client_id}/old-secret",
    operation_id = "endOldClientSecret",
    responses((status = 204, description = "Only the current secret works.")),
)]
async fn end_old_secret(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    if !client::end_old_secret(state.store(), &id, store::now()).await? {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::ClientUpdated)
        .subject(id)
        .detail("fields", "old_secret");

    event::record(state.store(), entry).await;

    Ok(http::StatusCode::NO_CONTENT)
}

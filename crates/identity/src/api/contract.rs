//! The contract of the management API, as `OpenAPI` 3.1, made from the handlers.
//!
//! Each handler says what is particular to it: its path, what it reads and what it answers
//! when it works. [`document`] adds what follows from that and would be the same text on every
//! handler: the tag, the scope, the ids in the path, and the ways to fail.

use std::sync;

use axum::http::header;
use axum::response::IntoResponse;
use utoipa::PartialSchema;
use utoipa::ToSchema;
use utoipa::openapi::Content;
use utoipa::openapi::HeaderBuilder;
use utoipa::openapi::InfoBuilder;
use utoipa::openapi::LicenseBuilder;
use utoipa::openapi::ObjectBuilder;
use utoipa::openapi::OpenApi;
use utoipa::openapi::PathItem;
use utoipa::openapi::Ref;
use utoipa::openapi::RefOr;
use utoipa::openapi::Required;
use utoipa::openapi::Response;
use utoipa::openapi::ResponseBuilder;
use utoipa::openapi::Schema;
use utoipa::openapi::Server;
use utoipa::openapi::Type;
use utoipa::openapi::path::Operation;
use utoipa::openapi::path::ParameterBuilder;
use utoipa::openapi::path::ParameterIn;
use utoipa::openapi::schema::ArrayItems;
use utoipa::openapi::security::AuthorizationCode;
use utoipa::openapi::security::ClientCredentials;
use utoipa::openapi::security::Flow;
use utoipa::openapi::security::OAuth2;
use utoipa::openapi::security::Scopes;
use utoipa::openapi::security::SecurityRequirement;
use utoipa::openapi::security::SecurityScheme;
use utoipa::openapi::tag::TagBuilder;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::PREFIX;
use super::problem;
use crate::oauth;
use crate::server;

/// What the contract says before the first route.
const ABOUT: &str = include_str!("about.md");

/// The name of the security scheme.
const SCHEME: &str = "identity";

/// The tags, with what each is about. The first segment of a path is its tag.
const TAGS: [(&str, &str); 14] = [
    ("Users", "The people who sign in."),
    (
        "Groups",
        "Groups of users, which the `groups` claim carries.",
    ),
    (
        "Clients",
        "The applications that sign people in or act for themselves.",
    ),
    (
        "APIs",
        "The services that accept access tokens, and the scopes they define.",
    ),
    (
        "Attributes",
        "What the deployment keeps about its users, such as a department.",
    ),
    ("Keys", "The keys that sign tokens."),
    ("Events", "The record of who did what."),
    ("Webhooks", "The servers that hear of the events."),
    (
        "Brand",
        "The primary color and the logo of the public pages and the console.",
    ),
    ("Sign-up", "Who can make an account without an invitation."),
    (
        "Providers",
        "The places that people can sign in with, such as Google.",
    ),
    ("Account", "What signed-in users do for themselves."),
    ("Instance", "What the deployment is set up to do."),
    ("Contract", "This document."),
];

/// What the ids in the paths are.
const IDS: [(&str, &str); 11] = [
    ("user_id", "The id of a user."),
    (
        "session_id",
        "The id of a session, which is the `sid` of its tokens.",
    ),
    ("group_id", "The id of a group."),
    (
        "client_id",
        "The id of a client: 1 to 64 letters, digits, `-`, `_` or `.`.",
    ),
    ("api_id", "The id of an API."),
    ("attribute_name", "The name of an attribute."),
    ("factor_id", "The id of a factor, of any kind."),
    ("passkey_id", "The id of a passkey."),
    ("provider_id", "The id of a provider."),
    ("connection_id", "The id of a connection."),
    ("webhook_id", "The id of a webhook."),
];

/// The contract as JSON, made at the first request for it.
static DOCUMENT: sync::LazyLock<String> = sync::LazyLock::new(|| {
    // Its keys are text and its values are plain data, which always can be written.
    serde_json::to_string(&document()).unwrap_or_default()
});

/// Returns the contract, whatever the settings say about serving it.
///
/// # Examples
///
/// ```
/// use identity::api::contract;
///
/// let document = contract::json();
///
/// assert!(document.contains("/users/{user_id}"));
/// ```
pub fn json() -> &'static str {
    &DOCUMENT
}

/// Returns the route of the contract.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new().routes(routes!(show))
}

/// Read this contract
///
/// Only there when the deployment has `IDENTITY_OPENAPI=true`.
#[utoipa::path(
    get,
    path = "/openapi.json",
    operation_id = "getContract",
    responses(
        (status = 200, description = "This document, as JSON.", body = Object),
        (status = 404, response = NotFound),
        (status = 429, response = Throttled),
    ),
    security(()),
)]
async fn show() -> impl IntoResponse {
    // It needs no token: the contract is the same for every deployment of a version, and says
    // nothing about this one.
    let headers = [(header::CONTENT_TYPE, "application/json")];

    (headers, json())
}

/// Makes the contract from every route, and adds what they share.
fn document() -> OpenApi {
    let mut document = super::resources().merge(routes()).into_openapi();

    document.info = InfoBuilder::new()
        .title("Identity management API")
        .version("1.0.0")
        .description(Some(ABOUT))
        .license(Some(
            LicenseBuilder::new()
                .name("Apache 2.0")
                .identifier(Some("Apache-2.0"))
                .build(),
        ))
        .build();
    document.servers = Some(vec![Server::new(PREFIX)]);
    document.tags = Some(TAGS.map(tag).into());

    let components = document.components.get_or_insert_default();

    components.add_security_scheme(SCHEME, security_scheme());
    components.schemas.extend([
        (
            problem::Document::name().into(),
            problem::Document::schema(),
        ),
        (
            problem::FieldError::name().into(),
            problem::FieldError::schema(),
        ),
        (Id::name().into(), Id::schema()),
    ]);
    components
        .responses
        .extend(Failure::ALL.map(|failure| (failure.name().to_owned(), failure.response().into())));

    for (name, schema) in &mut components.schemas {
        refer_to_entries(name, schema);
    }

    for (path, item) in &mut document.paths.paths {
        for operation in operations(item) {
            complete(path, operation);
        }
    }

    document
}

/// Makes the schema of a page name the schema of its entries. The one that utoipa makes for a
/// generic type, such as `List_User`, repeats all of it instead.
fn refer_to_entries(name: &str, schema: &mut RefOr<Schema>) {
    let Some(entry) = name.strip_prefix("List_") else {
        return;
    };

    let RefOr::T(Schema::Object(page)) = schema else {
        return;
    };

    let Some(RefOr::T(Schema::Array(data))) = page.properties.get_mut("data") else {
        return;
    };

    data.items = ArrayItems::RefOrSchema(Box::new(Ref::from_schema_name(entry).into()));
}

/// Describes a tag.
fn tag((name, description): (&str, &str)) -> utoipa::openapi::Tag {
    TagBuilder::new()
        .name(name)
        .description(Some(description))
        .build()
}

/// Describes how a request proves that it is allowed.
fn security_scheme() -> SecurityScheme {
    let manage = "Manage the deployment. Only for members of `admins`.";
    let code = Scopes::from_iter([
        (oauth::MANAGE_SCOPE, manage),
        (oauth::ACCOUNT_SCOPE, "Manage your own account."),
    ]);
    let credentials = Scopes::from_iter([(oauth::MANAGE_SCOPE, "Manage the deployment.")]);
    let flows = [
        Flow::AuthorizationCode(AuthorizationCode::new(
            "/oauth/authorize",
            "/oauth/token",
            code,
        )),
        Flow::ClientCredentials(ClientCredentials::new("/oauth/token", credentials)),
    ];

    SecurityScheme::OAuth2(OAuth2::with_description(
        flows,
        "An access token of this deployment, in `Authorization` with the scheme `Bearer`.",
    ))
}

/// Returns the operations of a path.
fn operations(item: &mut PathItem) -> impl Iterator<Item = &mut Operation> {
    [
        &mut item.get,
        &mut item.put,
        &mut item.post,
        &mut item.patch,
        &mut item.delete,
    ]
    .into_iter()
    .flatten()
}

/// Makes a body that can be left out name its schema alone. Leaving it out is not sending
/// `null`, which is what utoipa writes for an `Option`.
fn drop_null(content: &mut RefOr<Content>) {
    let RefOr::T(content) = content else {
        return;
    };

    let Some(RefOr::T(Schema::OneOf(either))) = &content.schema else {
        return;
    };

    let named = either
        .items
        .iter()
        .find(|item| matches!(item, RefOr::Ref(_)))
        .cloned();

    if named.is_some() {
        content.schema = named;
    }
}

/// Adds to an operation what follows from its path and from what it reads.
fn complete(path: &str, operation: &mut Operation) {
    if let Some(RefOr::T(body)) = &mut operation.request_body {
        body.content.values_mut().for_each(drop_null);
    }

    let resource = path.split(['/', '.']).nth(1).unwrap_or_default();
    let parameters = operation.parameters.get_or_insert_default();
    let has_query = !parameters.is_empty();
    let ids = IDS
        .iter()
        .filter(|(name, _)| path.contains(&format!("{{{name}}}")));

    parameters.extend(ids.clone().map(|(name, description)| {
        ParameterBuilder::new()
            .name(*name)
            .parameter_in(ParameterIn::Path)
            .required(Required::True)
            .description(Some(*description))
            .schema(Some(id_schema(name)))
            .build()
            .into()
    }));

    let tag = TAGS
        .iter()
        .find(|(tag, _)| tag.eq_ignore_ascii_case(resource));

    // The contract is the one route whose path does not start with its tag.
    let tag = tag.map_or("Contract", |(tag, _)| *tag);

    operation.tags = Some(vec![tag.to_owned()]);

    // A handler that needs no token says so itself, and how it fails.
    if operation.security.is_some() {
        return;
    }

    let scope = if resource == "account" {
        oauth::ACCOUNT_SCOPE
    } else {
        oauth::MANAGE_SCOPE
    };

    operation.security = Some(vec![SecurityRequirement::new(SCHEME, [scope])]);

    let has_body = operation.request_body.is_some();
    let failures = [
        (Failure::Malformed, has_body || has_query),
        (Failure::Unauthenticated, true),
        (Failure::Forbidden, true),
        (Failure::NotFound, ids.count() > 0),
        (Failure::Invalid, has_body),
        (Failure::Throttled, true),
    ];

    for (failure, _) in failures.into_iter().filter(|(_, applies)| *applies) {
        let reference = Ref::from_response_name(failure.name());

        operation
            .responses
            .responses
            .insert(failure.status().to_string(), reference.into());
    }
}

/// Describes an id in a path. Only that of a client can be chosen.
fn id_schema(name: &str) -> RefOr<Schema> {
    if name == "client_id" {
        return ObjectBuilder::new()
            .schema_type(Type::String)
            .pattern(Some("^[A-Za-z0-9._-]{1,64}$"))
            .into();
    }

    reference::<Id>()
}

/// Returns a reference to a schema by its name.
pub(super) fn reference<T: ToSchema>() -> RefOr<Schema> {
    Ref::from_schema_name(T::name()).into()
}

/// The ways a request fails, which many operations share.
#[derive(Clone, Copy)]
enum Failure {
    /// See [`problem::Kind::Malformed`].
    Malformed,

    /// See [`problem::Kind::Unauthenticated`].
    Unauthenticated,

    /// See [`problem::Kind::Forbidden`].
    Forbidden,

    /// See [`problem::Kind::NotFound`].
    NotFound,

    /// See [`problem::Kind::Conflict`].
    Conflict,

    /// See [`problem::Kind::Invalid`].
    Invalid,

    /// See [`problem::Kind::Throttled`].
    Throttled,
}

/// Provides what the contract says about each failure.
impl Failure {
    /// Every failure.
    const ALL: [Self; 7] = [
        Self::Malformed,
        Self::Unauthenticated,
        Self::Forbidden,
        Self::NotFound,
        Self::Conflict,
        Self::Invalid,
        Self::Throttled,
    ];

    /// Returns the name of the response in the contract.
    fn name(self) -> &'static str {
        match self {
            Self::Malformed => "Malformed",
            Self::Unauthenticated => "Unauthenticated",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "NotFound",
            Self::Conflict => "Conflict",
            Self::Invalid => "Invalid",
            Self::Throttled => "Throttled",
        }
    }

    /// Returns the kind of the problem it answers with.
    fn kind(self) -> problem::Kind {
        match self {
            Self::Malformed => problem::Kind::Malformed,
            Self::Unauthenticated => problem::Kind::Unauthenticated,
            Self::Forbidden => problem::Kind::Forbidden,
            Self::NotFound => problem::Kind::NotFound,
            Self::Conflict => problem::Kind::Conflict,
            Self::Invalid => problem::Kind::Invalid,
            Self::Throttled => problem::Kind::Throttled,
        }
    }

    /// Returns the HTTP status.
    fn status(self) -> u16 {
        self.kind().status().as_u16()
    }

    /// Returns what it means.
    fn description(self) -> &'static str {
        match self {
            Self::Malformed => {
                "The body is not JSON, has a field this contract does not name or a value of \
            another type, or a query parameter cannot be read. `type` is \
            `urn:identity:problem:malformed`."
            }
            Self::Unauthenticated => {
                "There is no access token, or it is not good any more. `type` is \
            `urn:identity:problem:unauthenticated`."
            }
            Self::Forbidden => {
                "The token lacks the scope of this route, or its user may not use the scope any \
            more. `type` is `urn:identity:problem:forbidden`. For an administrator whose \
            login has no second factor it is `urn:identity:problem:second-factor-required`, \
            on the routes of `identity:manage` and on those that change the factors they \
            already have."
            }
            Self::NotFound => "Nothing has this id. `type` is `urn:identity:problem:not-found`.",
            Self::Conflict => {
                "The request is fine, and what is stored does not allow it: a name that is taken, \
            or a guard such as the last administrator. `detail` says which. `type` is \
            `urn:identity:problem:conflict`."
            }
            Self::Invalid => {
                "A field has a value that is not allowed. `errors` names each field. `type` is \
            `urn:identity:problem:invalid`."
            }
            Self::Throttled => {
                "Too many requests came from this address, or too many wrong passwords for this \
            account. `type` is `urn:identity:problem:throttled`."
            }
        }
    }

    /// Describes the response.
    fn response(self) -> Response {
        let content = Content::new(Some(reference::<problem::Document>()));
        let response = ResponseBuilder::new()
            .description(self.description())
            .content(problem::MEDIA_TYPE, content);

        let (name, description, kind) = match self {
            Self::Unauthenticated => (
                "WWW-Authenticate",
                "The scheme, `Bearer`, and what is wrong with the token (RFC 6750).",
                Type::String,
            ),
            Self::Throttled => ("Retry-After", "How many seconds to wait.", Type::Integer),
            _ => return response.build(),
        };

        let header = HeaderBuilder::new()
            .schema(Some(ObjectBuilder::new().schema_type(kind)))
            .description(Some(description))
            .build();

        response.header(name, header).build()
    }
}

/// Says on a handler that it can fail with [`Failure::Conflict`].
pub(super) enum Conflict {}

/// Names the response.
impl utoipa::ToResponse<'static> for Conflict {
    fn response() -> (&'static str, RefOr<Response>) {
        let failure = Failure::Conflict;

        (failure.name(), failure.response().into())
    }
}

/// Says on a handler that it can fail with [`Failure::NotFound`].
pub(super) enum NotFound {}

/// Names the response.
impl utoipa::ToResponse<'static> for NotFound {
    fn response() -> (&'static str, RefOr<Response>) {
        let failure = Failure::NotFound;

        (failure.name(), failure.response().into())
    }
}

/// Says on a handler that it can fail with [`Failure::Throttled`].
pub(super) enum Throttled {}

/// Names the response.
impl utoipa::ToResponse<'static> for Throttled {
    fn response() -> (&'static str, RefOr<Response>) {
        let failure = Failure::Throttled;

        (failure.name(), failure.response().into())
    }
}

/// The schema of an id that the server made.
pub(super) enum Id {}

/// Describes an id.
impl PartialSchema for Id {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(text_format("uuid")))
            .description(Some("A UUID version 7."))
            .examples(["019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d"])
            .into()
    }
}

/// Names the schema of an id.
impl ToSchema for Id {}

/// The schema of an address.
pub(super) enum Uri {}

/// Describes an address.
impl PartialSchema for Uri {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(text_format("uri")))
            .into()
    }
}

/// Names the schema of an address.
impl ToSchema for Uri {}

/// The schema of a scope that a client may ask for.
pub(super) enum Scope {}

/// Describes a scope.
impl PartialSchema for Scope {
    fn schema() -> RefOr<Schema> {
        let built_in = oauth::SCOPES
            .into_iter()
            .chain([oauth::MANAGE_SCOPE, oauth::ACCOUNT_SCOPE])
            .collect::<Vec<_>>()
            .join("`, `");

        ObjectBuilder::new()
            .schema_type(Type::String)
            .description(Some(format!(
                "A scope that an API of the deployment defines, the name of an attribute that does not go with `profile`, or one that is built in: `{built_in}`."
            )))
            .examples(["openid", "orders:read"])
            .into()
    }
}

/// Names the schema of a scope.
impl ToSchema for Scope {}

/// Returns the format of a text.
fn text_format(name: &str) -> utoipa::openapi::SchemaFormat {
    utoipa::openapi::SchemaFormat::Custom(name.to_owned())
}

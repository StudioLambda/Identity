//! The errors of the management API, as `application/problem+json` (RFC 9457).

use axum::extract;
use axum::http;
use axum::http::header;
use axum::middleware;
use axum::response;
use axum::response::IntoResponse;

use crate::attribute;
use crate::brand;
use crate::client;
use crate::connection;
use crate::consent;
use crate::event;
use crate::key;
use crate::link;
use crate::mail;
use crate::mailbox;
use crate::page;
use crate::passkey;
use crate::password;
use crate::provider;
use crate::quota;
use crate::resource;
use crate::session;
use crate::sign_up;
use crate::throttle;
use crate::totp;
use crate::user;
use crate::webhook;

/// The media type of a problem.
pub(super) const MEDIA_TYPE: &str = "application/problem+json";

/// The kinds of problems. The contract lists them, and none changes its meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The request cannot be read.
    Malformed,

    /// There is no good access token.
    Unauthenticated,

    /// The access token does not allow this.
    Forbidden,

    /// The login has no second factor, and this needs one.
    SecondFactorRequired,

    /// The account has no password to ask for, and its login is not recent.
    LoginRequired,

    /// Nothing has this id, or there is no such route.
    NotFound,

    /// The route exists, for another method.
    MethodNotAllowed,

    /// What is stored does not allow the change.
    Conflict,

    /// The mail server did not take a message.
    EmailFailed,

    /// The body is over the limit.
    TooLarge,

    /// A field has a value that is not allowed.
    Invalid,

    /// Too many requests, or too many wrong passwords.
    Throttled,

    /// The answer took too long.
    Timeout,

    /// Something failed on our side.
    Internal,

    /// This instance cannot serve now.
    Unavailable,
}

/// Provides what each kind is on the wire.
impl Kind {
    /// Every kind, in the order of the contract.
    const ALL: [Self; 15] = [
        Self::Malformed,
        Self::Unauthenticated,
        Self::Forbidden,
        Self::SecondFactorRequired,
        Self::LoginRequired,
        Self::NotFound,
        Self::MethodNotAllowed,
        Self::Conflict,
        Self::EmailFailed,
        Self::TooLarge,
        Self::Invalid,
        Self::Throttled,
        Self::Timeout,
        Self::Internal,
        Self::Unavailable,
    ];

    /// Returns the `type`.
    fn urn(self) -> String {
        format!("urn:identity:problem:{}", self.name())
    }

    /// Returns the last part of the `type`.
    fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::SecondFactorRequired => "second-factor-required",
            Self::LoginRequired => "login-required",
            Self::NotFound => "not-found",
            Self::MethodNotAllowed => "method-not-allowed",
            Self::Conflict => "conflict",
            Self::EmailFailed => "email-failed",
            Self::TooLarge => "too-large",
            Self::Invalid => "invalid",
            Self::Throttled => "throttled",
            Self::Timeout => "timeout",
            Self::Internal => "internal",
            Self::Unavailable => "unavailable",
        }
    }

    /// Returns the `title`, which people read.
    fn title(self) -> &'static str {
        match self {
            Self::Malformed => "The request cannot be read",
            Self::Unauthenticated => "The access token is missing or not good",
            Self::Forbidden => "The access token does not allow this",
            Self::SecondFactorRequired => "This needs a login with a second factor",
            Self::LoginRequired => "This needs a new login",
            Self::NotFound => "There is nothing here",
            Self::MethodNotAllowed => "The method is not allowed here",
            Self::Conflict => "What is stored does not allow this",
            Self::EmailFailed => "The mail server did not take the message",
            Self::TooLarge => "The body is too large",
            Self::Invalid => "A field is not valid",
            Self::Throttled => "Too many tries, wait a moment",
            Self::Timeout => "The answer took too long",
            Self::Internal => "Something failed on the server",
            Self::Unavailable => "The server cannot answer now",
        }
    }

    /// Returns the HTTP status.
    pub(super) fn status(self) -> http::StatusCode {
        match self {
            Self::Malformed => http::StatusCode::BAD_REQUEST,
            Self::Unauthenticated => http::StatusCode::UNAUTHORIZED,
            Self::Forbidden | Self::SecondFactorRequired | Self::LoginRequired => {
                http::StatusCode::FORBIDDEN
            }
            Self::NotFound => http::StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => http::StatusCode::METHOD_NOT_ALLOWED,
            Self::Conflict => http::StatusCode::CONFLICT,
            Self::EmailFailed => http::StatusCode::BAD_GATEWAY,
            Self::TooLarge => http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::Invalid => http::StatusCode::UNPROCESSABLE_ENTITY,
            Self::Throttled => http::StatusCode::TOO_MANY_REQUESTS,
            Self::Timeout => http::StatusCode::REQUEST_TIMEOUT,
            Self::Internal => http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unavailable => http::StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Returns the kind of an error that was made outside the handlers, by its status.
    fn of_status(status: http::StatusCode) -> Self {
        match status {
            http::StatusCode::NOT_FOUND => Self::NotFound,
            http::StatusCode::METHOD_NOT_ALLOWED => Self::MethodNotAllowed,
            http::StatusCode::REQUEST_TIMEOUT => Self::Timeout,
            http::StatusCode::PAYLOAD_TOO_LARGE => Self::TooLarge,
            http::StatusCode::TOO_MANY_REQUESTS => Self::Throttled,
            http::StatusCode::SERVICE_UNAVAILABLE => Self::Unavailable,
            status if status.is_client_error() => Self::Malformed,
            _ => Self::Internal,
        }
    }
}

/// A field of the body that is at fault.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(example = json!({"field": "email", "detail": "is not an email address"}))]
pub(crate) struct FieldError {
    /// The name of the field. An entry of a list is `name/index`, counted from 0.
    field: String,

    /// What is wrong with it, for people.
    detail: String,
}

/// Why a request to the management API failed.
#[derive(Debug)]
pub(crate) struct Problem {
    /// What went wrong, for programs.
    kind: Kind,

    /// What went wrong this time, for people.
    detail: Option<String>,

    /// The fields at fault.
    errors: Vec<FieldError>,

    /// The `WWW-Authenticate` header of RFC 6750, for a token that is not enough.
    challenge: Option<String>,

    /// The seconds to wait, for `Retry-After`.
    retry_after: Option<i64>,
}

/// Describes the `type` of a problem, for the contract.
fn type_schema() -> utoipa::openapi::Object {
    let names = Kind::ALL.map(Kind::urn);

    utoipa::openapi::ObjectBuilder::new()
        .schema_type(utoipa::openapi::Type::String)
        .format(Some(utoipa::openapi::SchemaFormat::Custom(
            "uri".to_owned(),
        )))
        .description(Some("The kind of the problem, for programs."))
        .enum_values(Some(names))
        .build()
}

/// What went wrong (RFC 9457).
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Problem,
    example = json!({
        "type": "urn:identity:problem:invalid",
        "title": "A field is not valid",
        "status": 422,
        "detail": "one field is not valid",
        "errors": [{"field": "redirect_uris/0", "detail": "must use https"}]
    }),
)]
pub(super) struct Document<'a> {
    /// The kind of the problem, for programs.
    #[schema(schema_with = type_schema)]
    r#type: String,

    /// The kind of the problem, for people. It is the same for every problem of a type.
    title: &'static str,

    /// The HTTP status.
    #[schema(value_type = i32)]
    status: u16,

    /// What went wrong this time.
    #[schema(value_type = String, required = false)]
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,

    /// The fields at fault, when there are any.
    #[schema(value_type = Vec<FieldError>, required = false)]
    #[serde(skip_serializing_if = "<[FieldError]>::is_empty")]
    errors: &'a [FieldError],
}

/// Provides one constructor for each way a request fails.
impl Problem {
    /// Makes a problem that says no more than its kind.
    pub(crate) fn new(kind: Kind) -> Self {
        Self {
            kind,
            detail: None,
            errors: Vec::new(),
            challenge: None,
            retry_after: None,
        }
    }

    /// Adds what went wrong this time.
    fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());

        self
    }

    /// Adds the challenge of RFC 6750.
    fn with_challenge(mut self, challenge: impl Into<String>) -> Self {
        self.challenge = Some(challenge.into());

        self
    }

    /// The request cannot be read, for this reason.
    pub(crate) fn malformed(detail: impl Into<String>) -> Self {
        Self::new(Kind::Malformed).with_detail(detail)
    }

    /// The request has no access token.
    pub(crate) fn unauthenticated() -> Self {
        Self::new(Kind::Unauthenticated)
            .with_detail("send an access token as `Authorization: Bearer`")
            .with_challenge("Bearer")
    }

    /// The access token is not good, or not any more. Why stays in here.
    pub(crate) fn invalid_token() -> Self {
        Self::new(Kind::Unauthenticated)
            .with_detail("the access token is not good")
            .with_challenge(r#"Bearer error="invalid_token""#)
    }

    /// The access token is good and does not allow what `scope` allows.
    pub(crate) fn insufficient_scope(scope: &str) -> Self {
        let challenge = format!(r#"Bearer error="insufficient_scope", scope="{scope}""#);

        Self::new(Kind::Forbidden)
            .with_detail(format!("this needs the scope {scope}"))
            .with_challenge(challenge)
    }

    /// The login of an administrator has no second factor.
    pub(crate) fn second_factor_required() -> Self {
        Self::new(Kind::SecondFactorRequired).with_detail(
            "sign in with your second factor, or add one to your account if it has none",
        )
    }

    /// The account has no password to ask for, so a recent login has to do.
    pub(crate) fn login_required() -> Self {
        Self::new(Kind::LoginRequired)
            .with_detail("sign out and in again, the account has no password to ask for")
    }

    /// Nothing has the id of the request.
    pub(crate) fn not_found() -> Self {
        Self::new(Kind::NotFound)
    }

    /// What is stored does not allow the change, for this reason.
    pub(crate) fn conflict(detail: impl Into<String>) -> Self {
        Self::new(Kind::Conflict).with_detail(detail)
    }

    /// One field has a value that is not allowed.
    pub(crate) fn invalid(field: impl Into<String>, detail: impl Into<String>) -> Self {
        let mut problem = Self::new(Kind::Invalid);

        problem.errors.push(FieldError {
            field: field.into(),
            detail: detail.into(),
        });

        problem
    }

    /// There were too many tries. The next one is allowed after `seconds`.
    pub(crate) fn throttled(seconds: i64) -> Self {
        let mut problem = Self::new(Kind::Throttled);

        problem.retry_after = Some(seconds.max(1));

        problem
    }

    /// Something failed on our side. The cause goes to the log and not to the caller.
    pub(crate) fn fault(cause: &(dyn std::error::Error + 'static)) -> Self {
        tracing::error!(error = %cause, cause = ?cause.source(), "a request to the API failed");

        Self::new(Kind::Internal)
    }
}

/// Writes the problem as its JSON document, with the headers that belong to it.
impl IntoResponse for Problem {
    fn into_response(self) -> response::Response {
        let status = self.kind.status();
        let document = Document {
            r#type: self.kind.urn(),
            title: self.kind.title(),
            status: status.as_u16(),
            detail: self.detail.as_deref(),
            errors: &self.errors,
        };
        let media_type = [(header::CONTENT_TYPE, MEDIA_TYPE)];
        let mut response = (status, media_type, axum::Json(document)).into_response();
        let headers = response.headers_mut();

        // A scope name is the only thing in a challenge that is not fixed, and ours are ASCII.
        let challenge = self
            .challenge
            .and_then(|challenge| http::HeaderValue::from_str(&challenge).ok());

        headers.insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static(MEDIA_TYPE),
        );

        if let Some(challenge) = challenge {
            headers.insert(header::WWW_AUTHENTICATE, challenge);
        }

        if let Some(seconds) = self.retry_after {
            headers.insert(header::RETRY_AFTER, http::HeaderValue::from(seconds));
        }

        response
    }
}

/// Turns an error of the API that was not made by a handler into a problem: an unknown
/// path, another method, a body over the limit, a timeout, an address over its limit.
///
/// It wraps every layer that can refuse a request, so no caller has to read two formats.
/// The headers that were set, such as `Allow` and `Retry-After`, stay.
pub(crate) async fn problems(
    request: extract::Request,
    next: middleware::Next,
) -> response::Response {
    let is_api = request.uri().path().starts_with(super::PREFIX);
    let answer = next.run(request).await;
    let status = answer.status();
    let is_error = status.is_client_error() || status.is_server_error();
    let is_problem = answer
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|media_type| media_type == MEDIA_TYPE);

    if !is_api || !is_error || is_problem {
        return answer;
    }

    let mut problem = Problem::new(Kind::of_status(status)).into_response();

    for (name, value) in answer.headers() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            problem.headers_mut().append(name, value.clone());
        }
    }

    problem
}

/// Names the field that breaks a rule of users and groups.
impl From<user::Error> for Problem {
    fn from(error: user::Error) -> Self {
        let words = error.to_string();

        match error {
            user::Error::InvalidEmail => Self::invalid("email", words),
            user::Error::InvalidName => Self::invalid("name", words),
            user::Error::Store(_) => Self::fault(&error),
            _ => Self::conflict(words),
        }
    }
}

/// Hides a failure to read or change the brand.
impl From<brand::Error> for Problem {
    fn from(error: brand::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to make the link of an address.
impl From<mailbox::Error> for Problem {
    fn from(error: mailbox::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to read or change who can make an account.
impl From<sign_up::Error> for Problem {
    fn from(error: sign_up::Error) -> Self {
        Self::fault(&error)
    }
}

/// Names the field that is not valid, and hides every other failure.
impl From<provider::Error> for Problem {
    fn from(error: provider::Error) -> Self {
        match error {
            provider::Error::Invalid(invalid) => Self::invalid(invalid.field, invalid.reason),
            error => Self::fault(&error),
        }
    }
}

/// Names the field of a webhook that cannot have its value, and hides the rest.
impl From<webhook::Error> for Problem {
    fn from(error: webhook::Error) -> Self {
        match error {
            webhook::Error::Invalid(invalid) => Self::invalid(invalid.field, invalid.reason),
            error => Self::fault(&error),
        }
    }
}

/// Hides a failure to read or write a connection.
impl From<connection::Error> for Problem {
    fn from(error: connection::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to count a use.
impl From<quota::Error> for Problem {
    fn from(error: quota::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to read the audit log.
impl From<event::Error> for Problem {
    fn from(error: event::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to issue a link.
impl From<link::Error> for Problem {
    fn from(error: link::Error) -> Self {
        Self::fault(&error)
    }
}

/// A message that was not sent. The log of the instance has what the mail server said.
impl From<mail::Error> for Problem {
    fn from(error: mail::Error) -> Self {
        let words = error.to_string();

        match error {
            mail::Error::Off => Self::conflict(words),
            mail::Error::Address(_) => Self::invalid("email", words),
            _ => Self::new(Kind::EmailFailed).with_detail(words),
        }
    }
}

/// Hides a failure to read a client.
impl From<client::Error> for Problem {
    fn from(error: client::Error) -> Self {
        Self::fault(&error)
    }
}

/// Turns an error of the attributes into the field at fault.
impl From<attribute::Error> for Problem {
    fn from(error: attribute::Error) -> Self {
        let words = error.to_string();

        match &error {
            attribute::Error::InvalidName(_) => Self::invalid("name", words),
            attribute::Error::InvalidDescription => Self::invalid("description", words),
            attribute::Error::Unknown(name) | attribute::Error::InvalidValue(name) => {
                Self::invalid(format!("attributes/{name}"), words)
            }
            attribute::Error::Store(_) => Self::fault(&error),
            attribute::Error::NameTaken | attribute::Error::TooMany => Self::conflict(words),
        }
    }
}

/// Hides a failure to read an API.
impl From<resource::Error> for Problem {
    fn from(error: resource::Error) -> Self {
        Self::fault(&error)
    }
}

/// Turns an error of the consents into a fault: none of them is about the request.
impl From<consent::Error> for Problem {
    fn from(error: consent::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to read or rotate the keys.
impl From<key::Error> for Problem {
    fn from(error: key::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to read or end a session.
impl From<session::Error> for Problem {
    fn from(error: session::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to count a failed login.
impl From<throttle::Error> for Problem {
    fn from(error: throttle::Error) -> Self {
        Self::fault(&error)
    }
}

/// Tells an issue with the name or the deployment apart from a fault.
impl From<passkey::Error> for Problem {
    fn from(error: passkey::Error) -> Self {
        let words = error.to_string();

        match error {
            passkey::Error::InvalidName => Self::invalid("name", words),
            passkey::Error::Unavailable => Self::conflict(words),
            _ => Self::fault(&error),
        }
    }
}

/// A second factor that could not be read or checked is a fault.
impl From<totp::Error> for Problem {
    fn from(error: totp::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure to hash a password.
impl From<password::Error> for Problem {
    fn from(error: password::Error) -> Self {
        Self::fault(&error)
    }
}

/// Hides a failure of the code the login page shares with the API.
impl From<page::Error> for Problem {
    fn from(error: page::Error) -> Self {
        Self::fault(&error)
    }
}

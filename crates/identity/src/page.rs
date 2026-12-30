//! What every HTML page of Identity shares: how it is served, and how its forms are
//! protected.
//!
//! The pages are the few a browser needs to sign in. They come from `templates/`, which
//! `ui/login` renders from Design components. They carry no script, except the login page
//! where passkeys are possible: a browser hands one only to a script.
//!
//! - [`html`] renders a template under [`CONTENT_SECURITY_POLICY`].
//! - [`html_with_script`] does the same under [`SCRIPT_CONTENT_SECURITY_POLICY`].
//! - [`Csrf`] ties a form to the browser it was shown to, and [`check_post`] refuses a
//!   form that fails that check or comes from another origin.
//! - [`local_destination`] decides where a browser may be sent after a form.

use askama::Template;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::client;
use crate::config;
use crate::consent;
use crate::grant;
use crate::link;
use crate::passkey;
use crate::password;
use crate::secret;
use crate::server;
use crate::session;
use crate::throttle;
use crate::totp;
use crate::user;

/// The content security policy of every HTML page: our stylesheet, the icons written into
/// it, forms that post back to us, and nothing else. No script runs, inline or not, and no
/// inline style applies.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; style-src 'self'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The policy of a page with a script: a file of ours may run and may ask us, and still
/// nothing inline and nothing from elsewhere.
pub const SCRIPT_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The path of the stylesheet of the pages.
pub const STYLESHEET_PATH: &str = "/assets/login.css";

/// The stylesheet, rendered by `ui/login` from the Design components the pages use.
const STYLESHEET: &str = include_str!("../assets/login.css");

/// The path of the script that signs in with a passkey.
pub const PASSKEY_SCRIPT_PATH: &str = "/assets/passkey.js";

/// The script, copied by `ui/login` from its source there.
const PASSKEY_SCRIPT: &str = include_str!("../assets/passkey.js");

/// The name of the cookie that holds the CSRF secret of a browser. See
/// [`session::COOKIE`] for what the prefix does.
pub const CSRF_COOKIE: &str = "__Host-identity-csrf";

/// The name of the CSRF cookie on an issuer without TLS, where a browser refuses the
/// prefix.
pub const INSECURE_CSRF_COOKIE: &str = "identity-csrf";

/// Why a page could not be produced. Each one is a fault of the server, logged with its
/// cause and answered with 500.
///
/// # Examples
///
/// ```
/// use identity::page;
/// use identity::user;
///
/// let error = page::Error::from(user::Error::InvalidEmail);
///
/// assert_eq!(error.to_string(), "the email address is not valid");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A template failed to render.
    #[error("rendering a page")]
    Render(#[from] askama::Error),

    /// A user could not be read or written.
    #[error(transparent)]
    User(#[from] user::Error),

    /// A session could not be read or written.
    #[error(transparent)]
    Session(#[from] session::Error),

    /// A password could not be hashed or verified.
    #[error(transparent)]
    Password(#[from] password::Error),

    /// The system gave no random bytes.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// A one-time link could not be read or redeemed.
    #[error(transparent)]
    Link(#[from] link::Error),

    /// A client could not be read.
    #[error(transparent)]
    Client(#[from] client::Error),

    /// An authorization code could not be issued.
    #[error(transparent)]
    Grant(#[from] grant::Error),

    /// A consent could not be read or written.
    #[error(transparent)]
    Consent(#[from] consent::Error),

    /// The failed logins of an account could not be read or written.
    #[error(transparent)]
    Throttle(#[from] throttle::Error),

    /// A second factor could not be read or checked.
    #[error(transparent)]
    Totp(#[from] totp::Error),

    /// A login with a passkey could not be started or checked.
    #[error(transparent)]
    Passkey(#[from] passkey::Error),
}

/// Logs the fault and answers with a page that says nothing about it.
impl IntoResponse for Error {
    fn into_response(self) -> axum::response::Response {
        tracing::error!(error = %self, cause = ?std::error::Error::source(&self), "a page failed");

        let status = http::StatusCode::INTERNAL_SERVER_ERROR;

        notice(status, "Something went wrong", "Try again in a moment.")
    }
}

/// A page with a few words and a way to the login page: for a request that was refused
/// or failed, and for one that is done.
#[derive(Template)]
#[template(path = "notice.html")]
struct NoticePage<'a> {
    /// What happened, in a few words.
    title: &'a str,

    /// What the person can do about it.
    message: &'a str,

    /// Whether something was done, and not refused.
    is_done: bool,
}

/// Renders a template as an HTML response with the given status.
///
/// # Errors
///
/// Returns [`Error::Render`] when the template fails, which a compiled template only
/// does when one of its values fails to format.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::page;
///
/// #[derive(askama::Template)]
/// #[template(source = "<p>{{ name }}</p>", ext = "html")]
/// struct Hello<'a> {
///     name: &'a str,
/// }
///
/// let response = page::html(http::StatusCode::OK, &Hello { name: "<Ada>" })?;
///
/// assert_eq!(response.headers()["content-security-policy"], page::CONTENT_SECURITY_POLICY);
/// # Ok::<(), page::Error>(())
/// ```
pub fn html(
    status: http::StatusCode,
    template: &impl Template,
) -> Result<axum::response::Response, Error> {
    html_under(CONTENT_SECURITY_POLICY, status, template)
}

/// Renders a template like [`html`], for a page that runs a script of ours.
///
/// # Errors
///
/// Returns [`Error::Render`] when the template fails.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::page;
///
/// #[derive(askama::Template)]
/// #[template(source = "<p>Hello</p>", ext = "html")]
/// struct Hello;
///
/// let response = page::html_with_script(http::StatusCode::OK, &Hello)?;
/// let policy = &response.headers()["content-security-policy"];
///
/// assert_eq!(policy, page::SCRIPT_CONTENT_SECURITY_POLICY);
/// # Ok::<(), page::Error>(())
/// ```
pub fn html_with_script(
    status: http::StatusCode,
    template: &impl Template,
) -> Result<axum::response::Response, Error> {
    html_under(SCRIPT_CONTENT_SECURITY_POLICY, status, template)
}

/// Renders a template as an HTML response under a content security policy.
fn html_under(
    policy: &'static str,
    status: http::StatusCode,
    template: &impl Template,
) -> Result<axum::response::Response, Error> {
    let body = template.render()?;

    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CONTENT_SECURITY_POLICY, policy),
    ];

    Ok((status, headers, body).into_response())
}

/// Builds a page of a few words with a button to the login page. It tells a person that
/// a request was refused, that it failed, or that it is done.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::page;
///
/// let response = page::notice(http::StatusCode::FORBIDDEN, "This form has expired", "Open it again.");
///
/// assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
/// ```
pub fn notice(status: http::StatusCode, title: &str, message: &str) -> axum::response::Response {
    // The page has no value that can fail to format. If it fails anyway, the words alone
    // still tell the person what happened.
    let page = NoticePage {
        title,
        message,
        is_done: status.is_success(),
    };

    html(status, &page).unwrap_or_else(|_| (status, title.to_owned()).into_response())
}

/// The page that sends a browser on after a form, when the way may end at a client.
#[derive(Template)]
#[template(path = "forward.html")]
struct ForwardPage<'a> {
    /// Where the browser goes next.
    location: &'a str,
}

/// Builds a page that sends the browser on to `location` at once, with a link for a
/// browser that does not.
///
/// A form whose answer is a redirect makes the browser hold every hop of the chain
/// against `form-action` of the page the form was on. A chain that ends at a client,
/// which is another origin, is then blocked by Chromium. This page ends the chain: what
/// follows it is a new navigation.
///
/// # Examples
///
/// ```
/// let response = identity::page::forward("/oauth/authorize?client_id=app")?;
///
/// assert_eq!(response.status(), axum::http::StatusCode::OK);
/// # Ok::<(), identity::page::Error>(())
/// ```
///
/// # Errors
///
/// Returns [`Error::Render`] when the template fails.
pub fn forward(location: &str) -> Result<axum::response::Response, Error> {
    html(http::StatusCode::OK, &ForwardPage { location })
}

/// Returns the routes the pages need: the stylesheet and the script.
///
/// # Examples
///
/// ```
/// let routes = identity::page::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(STYLESHEET_PATH, routing::get(stylesheet))
        .route(PASSKEY_SCRIPT_PATH, routing::get(passkey_script))
}

/// Answers `GET /assets/login.css`. The pages link it with a hash of its content in the
/// query, so a browser may keep it for good.
async fn stylesheet() -> impl IntoResponse {
    asset("text/css; charset=utf-8", STYLESHEET)
}

/// Answers `GET /assets/passkey.js`, linked in the same way.
async fn passkey_script() -> impl IntoResponse {
    asset("text/javascript; charset=utf-8", PASSKEY_SCRIPT)
}

/// Builds the answer with a file whose address changes with its content.
fn asset(content_type: &'static str, content: &'static str) -> impl IntoResponse {
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
    ];

    (headers, content)
}

/// The CSRF protection of one browser: a secret in a cookie, and its digest in each form.
///
/// A page from another site can make the browser post a form to Identity, and the browser
/// would attach its cookies. It cannot read the cookie, so it cannot fill in the field
/// that must match it. The cookie has the `__Host-` prefix, so no subdomain can plant one.
/// Nothing is stored: a visitor who never signs in costs no write.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::config;
/// use identity::page;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
/// let csrf = page::Csrf::issue(&settings, &http::HeaderMap::new())?;
///
/// assert_eq!(csrf.field().len(), 64);
/// assert!(csrf.set_cookie().is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Csrf {
    /// The value of the hidden form field: the digest of the cookie value.
    field: String,

    /// The `Set-Cookie` value to send, when the browser had no usable cookie yet.
    set_cookie: Option<String>,
}

/// Provides issuing the protection for a page and checking it on a post.
impl Csrf {
    /// Prepares the protection for a page that shows a form.
    ///
    /// A browser that already has the cookie keeps it, so two tabs do not invalidate each
    /// other. Any other browser gets a new one.
    ///
    /// # Errors
    ///
    /// Returns [`secret::Error`] when the system has no randomness for a new secret.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(settings: &identity::config::Settings, headers: &axum::http::HeaderMap)
    /// # -> Result<(), identity::secret::Error> {
    /// let csrf = identity::page::Csrf::issue(settings, headers)?;
    /// # let _ = csrf;
    /// # Ok(())
    /// # }
    /// ```
    pub fn issue(settings: &config::Settings, headers: &http::HeaderMap) -> secret::Result<Self> {
        let name = csrf_cookie_name(settings);
        let existing = session::read_cookie(headers, name);

        if let Some(value) = existing.filter(|value| value.len() == secret::TOKEN_LENGTH) {
            let field = secret::Digest::of(value).to_hex();

            return Ok(Self {
                field,
                set_cookie: None,
            });
        }

        let token = secret::Token::generate()?;
        let secure = if name == CSRF_COOKIE { "; Secure" } else { "" };
        let value = token.expose();
        let set_cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}");

        Ok(Self {
            field: token.digest().to_hex(),
            set_cookie: Some(set_cookie),
        })
    }

    /// Returns the value for the hidden `csrf` field of the form.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(csrf: &identity::page::Csrf) {
    /// println!(r#"<input type="hidden" name="csrf" value="{}">"#, csrf.field());
    /// # }
    /// ```
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Returns the `Set-Cookie` value the response must carry, or `None` when the browser
    /// already has the cookie.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(csrf: &identity::page::Csrf) {
    /// if let Some(cookie) = csrf.set_cookie() {
    ///     println!("Set-Cookie: {cookie}");
    /// }
    /// # }
    /// ```
    pub fn set_cookie(&self) -> Option<&str> {
        self.set_cookie.as_deref()
    }

    /// Adds the cookie of this protection to a response, when there is one to send.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(csrf: &identity::page::Csrf, response: axum::response::Response) {
    /// let response = csrf.attach(response);
    /// # let _ = response;
    /// # }
    /// ```
    #[must_use]
    pub fn attach(&self, mut response: axum::response::Response) -> axum::response::Response {
        let value = self
            .set_cookie
            .as_deref()
            .and_then(|cookie| http::HeaderValue::from_str(cookie).ok());

        if let Some(value) = value {
            response.headers_mut().append(header::SET_COOKIE, value);
        }

        response
    }
}

/// Returns the name of the CSRF cookie for this deployment.
fn csrf_cookie_name(settings: &config::Settings) -> &'static str {
    if settings.issuer.starts_with("https://") {
        CSRF_COOKIE
    } else {
        INSECURE_CSRF_COOKIE
    }
}

/// Why [`check_post`] refused a form.
///
/// # Examples
///
/// ```
/// use identity::page;
///
/// assert_ne!(page::Refusal::Origin, page::Refusal::Csrf);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The `Origin` header is missing or names another origin than the issuer.
    Origin,

    /// The `csrf` field does not match the cookie of the browser, or one of them is
    /// missing.
    Csrf,
}

/// Turns a refusal into the 403 page a person sees.
impl IntoResponse for Refusal {
    fn into_response(self) -> axum::response::Response {
        let message = "Open the page again and send the form from there.";

        notice(
            http::StatusCode::FORBIDDEN,
            "This form could not be accepted",
            message,
        )
    }
}

/// Checks that a form post comes from one of our pages in this browser.
///
/// Two checks, and both must pass. The `Origin` header, which a browser sends with every
/// form post and a page cannot forge, must be the issuer. And the `csrf` field must be
/// the digest of the CSRF cookie, compared in constant time.
///
/// # Errors
///
/// Returns the [`Refusal`] of the first check that fails.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::config;
/// use identity::page;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
/// let mut headers = http::HeaderMap::new();
///
/// headers.insert(http::header::ORIGIN, http::HeaderValue::from_static("https://evil.example.com"));
///
/// assert_eq!(page::check_post(&settings, &headers, "anything"), Err(page::Refusal::Origin));
/// # Ok::<(), config::Error>(())
/// ```
pub fn check_post(
    settings: &config::Settings,
    headers: &http::HeaderMap,
    field: &str,
) -> Result<(), Refusal> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());

    if origin != Some(settings.issuer.as_str()) {
        return Err(Refusal::Origin);
    }

    let cookie = session::read_cookie(headers, csrf_cookie_name(settings));
    let expected = cookie.map(secret::Digest::of);
    let presented = secret::Digest::from_hex(field);

    match (expected, presented) {
        (Some(expected), Some(presented)) if expected == presented => Ok(()),
        _ => Err(Refusal::Csrf),
    }
}

/// Returns `text` when it is a path on this server, the only place a form may send a
/// browser on to. Anything that could leave the origin is refused.
///
/// # Examples
///
/// ```
/// use identity::page;
///
/// assert_eq!(page::local_destination("/oauth/authorize?client_id=app"), Some("/oauth/authorize?client_id=app"));
/// assert_eq!(page::local_destination("https://evil.example.com"), None);
/// assert_eq!(page::local_destination("//evil.example.com"), None);
/// assert_eq!(page::local_destination("/\\evil.example.com"), None);
/// ```
pub fn local_destination(text: &str) -> Option<&str> {
    let leaves = text.starts_with("//") || text.contains('\\') || text.contains(char::is_control);

    (text.starts_with('/') && !leaves).then_some(text)
}

/// Builds a 303 redirect, which makes a browser fetch `location` with `GET` after a post.
///
/// # Examples
///
/// ```
/// let response = identity::page::see_other("/login");
///
/// assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
/// ```
pub fn see_other(location: &str) -> axum::response::Response {
    axum::response::Redirect::to(location).into_response()
}

//! The client: which deployment it calls, how it proves itself, and sending a request.
//!
//! With [`Builder::credentials`] it gets its own access tokens. It keeps one until shortly
//! before it expires, and every clone shares it. With [`Builder::token`] it sends a token
//! you already have, such as the one of a signed-in user.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

#[cfg(feature = "tls")]
use rustls_platform_verifier::BuilderVerifierExt;

use crate::account::Account;
use crate::apis::Apis;
use crate::attributes::Attributes;
use crate::brand::Branding;
use crate::clients::Clients;
use crate::events::Events;
use crate::groups::Groups;
use crate::keys::Keys;
use crate::problem::Error;
use crate::problem::Problem;
use crate::problem::TokenError;
use crate::providers::Providers;
use crate::sign_up::SignUp;
use crate::users::Users;
use crate::webhooks::Webhooks;

/// The path every route of the management API starts with.
const PREFIX: [&str; 2] = ["api", "v1"];

/// The scope of the tokens the client gets for itself.
const SCOPE: &str = "identity:manage";

/// How long before its end a token is replaced, so that none expires on its way.
const MARGIN: Duration = Duration::from_secs(30);

/// How long a call may take when no HTTP client was given.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A client of one deployment. Cloning it is cheap, and the clones share the token.
#[derive(Clone)]
pub struct Client {
    /// The settings and the token.
    shared: Arc<Shared>,
}

/// What the clones of a client share.
struct Shared {
    /// The HTTP client.
    http: reqwest::Client,

    /// The address of the deployment.
    issuer: reqwest::Url,

    /// How the client proves itself.
    proof: Proof,

    /// The token it got for itself. The lock is held while a new one is fetched, so many
    /// calls at once fetch one.
    token: tokio::sync::Mutex<Option<Token>>,
}

/// How a client proves itself.
enum Proof {
    /// It gets tokens with its id and its secret.
    Credentials(Credentials),

    /// It sends this token.
    Token(String),
}

/// The id and the secret of a client that is registered for `client_credentials`.
struct Credentials {
    /// The `client_id`.
    id: String,

    /// The secret.
    secret: String,
}

/// An access token, and when to replace it.
struct Token {
    /// The token.
    text: String,

    /// The moment from which on a new one is fetched.
    stale_at: Instant,
}

/// The answer of the token endpoint.
#[derive(serde::Deserialize)]
struct Granted {
    /// The access token.
    access_token: String,

    /// How many seconds it is good for.
    expires_in: u64,
}

/// Builds a [`Client`]. [`Client::builder`] starts one.
#[must_use]
pub struct Builder {
    /// The address of the deployment, as it was given.
    issuer: String,

    /// How the client proves itself.
    proof: Option<Proof>,

    /// The HTTP client, when one was given.
    http: Option<reqwest::Client>,
}

/// Provides the settings.
impl Builder {
    /// Proves itself with the id and the secret of a client that is registered for the
    /// grant `client_credentials` and the scope `identity:manage`.
    pub fn credentials(mut self, id: impl Into<String>, secret: impl Into<String>) -> Self {
        self.proof = Some(Proof::Credentials(Credentials {
            id: id.into(),
            secret: secret.into(),
        }));

        self
    }

    /// Sends an access token you have. Nobody replaces it when it expires.
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.proof = Some(Proof::Token(token.into()));

        self
    }

    /// Sends requests through your own HTTP client, with its timeouts, proxies and
    /// certificates.
    pub fn http(mut self, http: reqwest::Client) -> Self {
        self.http = Some(http);

        self
    }

    /// Builds the client. It sends nothing yet.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Settings`] when the address is none, or when neither credentials
    /// nor a token were given, and [`Error::Http`] when the HTTP client cannot be made.
    pub fn build(self) -> Result<Client, Error> {
        let issuer = reqwest::Url::parse(&self.issuer)
            .ok()
            .filter(reqwest::Url::has_host)
            .ok_or_else(|| Error::Settings(format!("`{}` is not an address", self.issuer)))?;
        let proof = self
            .proof
            .ok_or_else(|| Error::Settings("give credentials or a token".to_owned()))?;

        let http = match self.http {
            Some(http) => http,
            None => default_http()?,
        };

        Ok(Client {
            shared: Arc::new(Shared {
                http,
                issuer,
                proof,
                token: tokio::sync::Mutex::new(None),
            }),
        })
    }
}

/// A request to the management API, before it is sent.
pub(crate) struct Call(reqwest::RequestBuilder);

/// Provides what a call may carry.
impl Call {
    /// Adds the fields of `query` to the query of the address.
    pub(crate) fn query(self, query: &impl serde::Serialize) -> Self {
        Self(self.0.query(query))
    }

    /// Sets the JSON body.
    pub(crate) fn body(self, body: &impl serde::Serialize) -> Self {
        Self(self.0.json(body))
    }
}

/// Provides building a client and the way to each resource.
impl Client {
    /// Starts a client of the deployment at `issuer`.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity_client::Client;
    ///
    /// let identity = Client::builder("https://id.example.com")
    ///     .credentials("provisioning", "the secret from its registration")
    ///     .build()?;
    /// # let _ = identity;
    /// # Ok::<(), identity_client::Error>(())
    /// ```
    pub fn builder(issuer: impl Into<String>) -> Builder {
        Builder {
            issuer: issuer.into(),
            proof: None,
            http: None,
        }
    }

    /// Leads to the users.
    pub fn users(&self) -> Users<'_> {
        Users { client: self }
    }

    /// Leads to the groups.
    pub fn groups(&self) -> Groups<'_> {
        Groups { client: self }
    }

    /// Leads to the clients: the applications registered with the deployment.
    pub fn clients(&self) -> Clients<'_> {
        Clients { client: self }
    }

    /// Leads to the signing keys.
    pub fn keys(&self) -> Keys<'_> {
        Keys { client: self }
    }

    /// Leads to the audit log.
    pub fn events(&self) -> Events<'_> {
        Events { client: self }
    }

    /// Leads to the APIs that accept the access tokens of the deployment.
    pub fn apis(&self) -> Apis<'_> {
        Apis { client: self }
    }

    /// Returns the operations on what the deployment keeps about its users.
    pub fn attributes(&self) -> Attributes<'_> {
        Attributes { client: self }
    }

    /// Leads to the brand of the pages.
    pub fn brand(&self) -> Branding<'_> {
        Branding { client: self }
    }

    /// Leads to the webhooks, the servers that hear what happens here.
    pub fn webhooks(&self) -> Webhooks<'_> {
        Webhooks { client: self }
    }

    /// Leads to the providers that people can sign in with.
    pub fn providers(&self) -> Providers<'_> {
        Providers { client: self }
    }

    /// Leads to who can make an account.
    pub fn sign_up(&self) -> SignUp<'_> {
        SignUp { client: self }
    }

    /// Leads to the account of the user whose token this client sends. A client with
    /// credentials of its own has no account.
    pub fn account(&self) -> Account<'_> {
        Account { client: self }
    }

    /// Reads the contract of the API, as `OpenAPI`. It needs no token, and is only
    /// there when the deployment has `IDENTITY_OPENAPI=true`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] when the call fails.
    pub async fn contract(&self) -> Result<serde_json::Value, Error> {
        let Call(request) = self.call(reqwest::Method::GET, &["openapi.json"])?;

        read(checked(request.send().await?).await?).await
    }

    /// Starts a call to the path made of `segments`, ids among them.
    ///
    /// Each one is escaped. The ones that no escaping keeps in their place are refused:
    /// ending the session `..` would end every session there is.
    pub(crate) fn call(&self, method: reqwest::Method, segments: &[&str]) -> Result<Call, Error> {
        let stray = segments
            .iter()
            .find(|segment| matches!(**segment, "" | "." | ".."));

        if let Some(stray) = stray {
            return Err(Error::Id((*stray).to_owned()));
        }

        let url = self.address(PREFIX.iter().chain(segments));

        Ok(Call(self.shared.http.request(method, url)))
    }

    /// Returns the address of a path of the deployment.
    fn address<'a>(&self, segments: impl Iterator<Item = &'a &'a str>) -> reqwest::Url {
        let mut url = self.shared.issuer.clone();

        url.set_query(None);
        url.set_fragment(None);

        // An address with a host can always have a path: `build` checked that it has one.
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }

        url
    }

    /// Sends a call and reads the JSON of the answer.
    pub(crate) async fn fetch<T: serde::de::DeserializeOwned>(
        &self,
        call: Call,
    ) -> Result<T, Error> {
        read(self.send(call).await?).await
    }

    /// Sends a call whose answer says nothing.
    pub(crate) async fn run(&self, call: Call) -> Result<(), Error> {
        self.send(call).await.map(|_| ())
    }

    /// Sends a call. When the server does not take the token the client got for itself, a
    /// new one is tried once: the old one may have been revoked, or signed with a key that
    /// is gone. The server did nothing with the first try, so the call runs once.
    async fn send(&self, call: Call) -> Result<reqwest::Response, Error> {
        let Call(request) = call;
        let again = request.try_clone();
        let token = self.token().await?;
        let answer = request.bearer_auth(&token).send().await?;
        let is_refused = answer.status() == reqwest::StatusCode::UNAUTHORIZED;
        let is_replaceable = matches!(self.shared.proof, Proof::Credentials(_));

        let Some(again) = again.filter(|_| is_refused && is_replaceable) else {
            return checked(answer).await;
        };

        self.forget(&token).await;

        let token = self.token().await?;

        checked(again.bearer_auth(token).send().await?).await
    }

    /// Returns the token to send: the given one, the one in memory, or a new one.
    async fn token(&self) -> Result<String, Error> {
        let credentials = match &self.shared.proof {
            Proof::Token(token) => return Ok(token.clone()),
            Proof::Credentials(credentials) => credentials,
        };
        let mut held = self.shared.token.lock().await;

        if let Some(token) = held
            .as_ref()
            .filter(|token| Instant::now() < token.stale_at)
        {
            return Ok(token.text.clone());
        }

        let token = self.fetch_token(credentials).await?;
        let text = token.text.clone();

        *held = Some(token);

        Ok(text)
    }

    /// Drops the token in memory, unless another call replaced it already.
    async fn forget(&self, text: &str) {
        let mut held = self.shared.token.lock().await;

        if held.as_ref().is_some_and(|token| token.text == text) {
            *held = None;
        }
    }

    /// Gets a new token from the token endpoint.
    async fn fetch_token(&self, credentials: &Credentials) -> Result<Token, Error> {
        let fields = [
            ("grant_type", "client_credentials"),
            ("scope", SCOPE),
            ("client_id", credentials.id.as_str()),
            ("client_secret", credentials.secret.as_str()),
        ];
        let asked_at = Instant::now();
        let request = self
            .shared
            .http
            .post(self.address(["oauth", "token"].iter()))
            .form(&fields);
        let answer = request.send().await?;
        let status = answer.status();

        if !status.is_success() {
            let refusal = answer.json::<TokenError>().await;

            return Err(refusal.map_or(Error::Unexpected(status.as_u16()), Error::Token));
        }

        let granted: Granted = answer.json().await?;
        let lifetime = Duration::from_secs(granted.expires_in);

        Ok(Token {
            text: granted.access_token,
            stale_at: asked_at + lifetime.saturating_sub(MARGIN),
        })
    }
}

/// Makes the HTTP client of whoever brings none.
#[cfg(not(feature = "tls"))]
fn default_http() -> Result<reqwest::Client, Error> {
    Ok(reqwest::Client::builder().timeout(TIMEOUT).build()?)
}

/// Makes the HTTP client of whoever brings none. It trusts what the system trusts.
///
/// The cryptography is named here. A program can have more than one implementation in its
/// tree, and rustls panics when it has to pick.
#[cfg(feature = "tls")]
fn default_http() -> Result<reqwest::Client, Error> {
    #[expect(
        deprecated,
        reason = "ring is what the rest of Identity builds, and aws-lc would be a second one"
    )]
    let cryptography = Arc::new(rustls::crypto::ring::default_provider());
    let settings = rustls::ClientConfig::builder_with_provider(cryptography)
        .with_safe_default_protocol_versions()
        .and_then(BuilderVerifierExt::with_platform_verifier)
        .map_err(|error| Error::Settings(error.to_string()))?
        .with_no_client_auth();

    Ok(reqwest::Client::builder()
        .timeout(TIMEOUT)
        .tls_backend_preconfigured(settings)
        .build()?)
}

/// Reads the JSON of an answer.
async fn read<T: serde::de::DeserializeOwned>(answer: reqwest::Response) -> Result<T, Error> {
    Ok(answer.json().await?)
}

/// Returns the answer when the call worked, and what the server says otherwise.
async fn checked(answer: reqwest::Response) -> Result<reqwest::Response, Error> {
    let status = answer.status();

    if status.is_success() {
        return Ok(answer);
    }

    let problem = answer.json::<Problem>().await;

    Err(
        problem.map_or(Error::Unexpected(status.as_u16()), |problem| {
            Error::Problem(Box::new(problem))
        }),
    )
}

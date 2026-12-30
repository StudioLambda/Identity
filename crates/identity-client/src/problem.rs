//! Why a call failed, and what the server says about it.

/// Why a call failed.
///
/// # Examples
///
/// ```no_run
/// # async fn run(identity: &identity_client::Client) -> Result<(), identity_client::Error> {
/// use identity_client::Error;
///
/// match identity.users().get("no-such-id").await {
///     Err(Error::Problem(problem)) if problem.status == 404 => println!("nobody"),
///     other => println!("{}", other?.email),
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A setting of the client cannot be used.
    #[error("{0}")]
    Settings(String),

    /// An id is empty or made of dots alone, so it cannot be a part of an address.
    #[error("`{0}` cannot be an id")]
    Id(String),

    /// The server refused the call and said why.
    #[error("{0}")]
    Problem(Box<Problem>),

    /// The token endpoint refused the credentials of the client.
    #[error("no access token: {0}")]
    Token(TokenError),

    /// The answer is not one of this API. Something in between may have answered.
    #[error("an answer with status {0} that is not from the management API")]
    Unexpected(u16),

    /// The request could not be sent, or the answer could not be read.
    #[error("calling Identity")]
    Http(#[from] reqwest::Error),
}

/// What went wrong, as the server says it (RFC 9457).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Problem {
    /// The kind of the problem, such as `urn:identity:problem:conflict`. It never changes
    /// for the same cause.
    pub r#type: String,

    /// The kind, in words.
    pub title: String,

    /// The HTTP status.
    pub status: u16,

    /// What went wrong this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,

    /// The fields at fault, when there are any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
}

/// Writes the title, the detail and every field, in one line for a log.
impl std::fmt::Display for Problem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.title)?;

        if let Some(detail) = &self.detail {
            write!(formatter, ": {detail}")?;
        }

        for error in &self.errors {
            write!(formatter, "; {} {}", error.field, error.detail)?;
        }

        Ok(())
    }
}

/// A field of the request that is at fault.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct FieldError {
    /// The name of the field, or `name/index` for an entry of a list.
    pub field: String,

    /// What is wrong with it.
    pub detail: String,
}

/// Why the token endpoint gave no token (RFC 6749, section 5.2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[non_exhaustive]
pub struct TokenError {
    /// The code of the error, such as `invalid_client`.
    pub error: String,

    /// What went wrong, in words.
    #[serde(default)]
    pub error_description: String,
}

/// Writes the code and the words.
impl std::fmt::Display for TokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.error, self.error_description)
    }
}

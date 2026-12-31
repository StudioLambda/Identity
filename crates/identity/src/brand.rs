//! The brand of the deployment: the primary color and the logo of the public pages and the
//! console.
//!
//! Each of the two comes from one place. When the settings have it, it is fixed: every start
//! gives the same, and the API refuses to change it. Otherwise it is in the store, where an
//! administrator changes it and every page has it at its next request.
//!
//! - [`Color`] and [`Logo`] are the values, checked wherever they come from. They end up in a
//!   stylesheet and in the browser of everyone who signs in, so neither can carry anything else.
//! - [`current`] says what the brand is, and [`change`] writes what the settings leave open.
//! - [`routes`] serves it to the pages: a stylesheet that sets two custom properties, which
//!   needs no change to the content security policy, and the logo as a file of our own origin.

use std::fmt;
use std::str::FromStr;

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response;
use axum::response::IntoResponse;
use axum::routing;
use base64::Engine;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::secret;
use crate::server;
use crate::store;

/// The path of the stylesheet that gives the pages their brand.
pub const STYLESHEET_PATH: &str = "/assets/brand.css";

/// The path of the logo.
pub const LOGO_PATH: &str = "/assets/logo";

/// The most bytes a logo may have. Every instance holds it, and as base64 in JSON it has to fit
/// in [`config::DEFAULT_REQUEST_BODY_LIMIT`].
pub const LOGO_LIMIT: usize = 40 * 1024;

/// The content security policy of the logo. In an `<img>` no script of an SVG ever runs. This
/// is for someone who opens the address itself: it runs no script there either.
pub const LOGO_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox";

/// How a PNG starts.
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Why a brand could not be read or written.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The store refused a statement or could not be reached.
    #[error("reading or writing the brand")]
    Store(#[source] hiqlite::Error),
}

/// A text that is no color.
///
/// # Examples
///
/// ```
/// use identity::brand;
///
/// assert_eq!("red".parse::<brand::Color>(), Err(brand::InvalidColor));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("must be a color such as #4f46e5")]
pub struct InvalidColor;

/// Why something is no logo.
///
/// # Examples
///
/// ```
/// use identity::brand;
///
/// let error = brand::Logo::new(b"GIF89a".to_vec()).unwrap_err();
///
/// assert_eq!(error, brand::InvalidLogo::Format);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLogo {
    /// It has more than [`LOGO_LIMIT`] bytes.
    #[error("must be at most {} KB", LOGO_LIMIT / 1024)]
    Size,

    /// It is not one of the formats.
    #[error("must be an SVG or a PNG")]
    Format,

    /// It is not a `data:` address with base64.
    #[error("must be a data: address with base64")]
    Encoding,
}

/// A color, as `#rrggbb` in lower case.
///
/// # Examples
///
/// ```
/// use identity::brand;
///
/// let color: brand::Color = "#4F46E5".parse()?;
///
/// assert_eq!(color.as_str(), "#4f46e5");
/// # Ok::<(), brand::InvalidColor>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Color(String);

/// Provides the text of the color.
impl Color {
    /// Returns the color as `#rrggbb`.
    ///
    /// # Examples
    ///
    /// ```
    /// let color: identity::brand::Color = "#facc15".parse()?;
    ///
    /// assert_eq!(color.as_str(), "#facc15");
    /// # Ok::<(), identity::brand::InvalidColor>(())
    /// ```
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Reads `#rrggbb`, and nothing else of what CSS takes for a color.
impl FromStr for Color {
    type Err = InvalidColor;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.strip_prefix('#').ok_or(InvalidColor)?;
        let is_color = digits.len() == 6 && digits.bytes().all(|digit| digit.is_ascii_hexdigit());

        is_color
            .then(|| Self(text.to_ascii_lowercase()))
            .ok_or(InvalidColor)
    }
}

/// A logo: the bytes of an SVG or a PNG, whose format was told from the bytes themselves.
///
/// # Examples
///
/// ```
/// use identity::brand;
///
/// let logo = brand::Logo::new(b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec())?;
///
/// assert_eq!(logo.media_type(), "image/svg+xml");
/// # Ok::<(), brand::InvalidLogo>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Logo(Vec<u8>);

/// Provides the ways to get a logo, and what serving it takes.
impl Logo {
    /// Checks the size and the format of a file.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidLogo::Size`] over [`LOGO_LIMIT`], and [`InvalidLogo::Format`] for
    /// anything but an SVG or a PNG.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::brand;
    ///
    /// let large = vec![b' '; brand::LOGO_LIMIT + 1];
    ///
    /// assert_eq!(brand::Logo::new(large).unwrap_err(), brand::InvalidLogo::Size);
    /// ```
    pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidLogo> {
        if bytes.len() > LOGO_LIMIT {
            return Err(InvalidLogo::Size);
        }

        media_type(&bytes)
            .map(|_| Self(bytes))
            .ok_or(InvalidLogo::Format)
    }

    /// Reads a `data:` address, which is what a browser makes of a file. The type it names is
    /// not believed.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidLogo::Encoding`] when it is no such address, and what [`Self::new`]
    /// returns.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::brand;
    ///
    /// let logo = brand::Logo::from_data_address("data:image/svg+xml;base64,PHN2Zy8+")?;
    ///
    /// assert_eq!(logo.media_type(), "image/svg+xml");
    /// # Ok::<(), brand::InvalidLogo>(())
    /// ```
    pub fn from_data_address(address: &str) -> Result<Self, InvalidLogo> {
        let (_, text) = address
            .strip_prefix("data:")
            .and_then(|rest| rest.split_once(";base64,"))
            .ok_or(InvalidLogo::Encoding)?;
        let decoded = base64::engine::general_purpose::STANDARD.decode(text);

        Self::new(decoded.map_err(|_| InvalidLogo::Encoding)?)
    }

    /// Returns the media type.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::brand;
    ///
    /// let logo = brand::Logo::new(b"\x89PNG\r\n\x1a\n".to_vec())?;
    ///
    /// assert_eq!(logo.media_type(), "image/png");
    /// # Ok::<(), brand::InvalidLogo>(())
    /// ```
    pub fn media_type(&self) -> &'static str {
        // Every logo passed the check, so this is only for a row that someone wrote by hand.
        media_type(&self.0).unwrap_or("application/octet-stream")
    }

    /// Returns the digest that is in the address of the logo, so that a new one has another.
    fn digest(&self) -> String {
        secret::Digest::of(&secret::encode(&self.0)).to_hex()
    }
}

/// Prints how large the logo is, and not all of it.
impl fmt::Debug for Logo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Logo({} bytes)", self.0.len())
    }
}

/// Tells the format of a file from its content.
fn media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(PNG) {
        return Some("image/png");
    }

    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.trim_start_matches('\u{feff}').trim_start();

    (text.starts_with('<') && text.contains("<svg")).then_some("image/svg+xml")
}

/// What the brand is now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Brand {
    /// The primary color, or `None` for the one of the design.
    pub(crate) color: Option<Color>,

    /// The digest of the logo, or `None` when there is none.
    pub(crate) logo: Option<String>,
}

/// Provides what the pages get.
impl Brand {
    /// Returns the address of the logo.
    pub(crate) fn logo_address(&self) -> Option<String> {
        let digest = self.logo.as_ref()?;

        Some(format!("{LOGO_PATH}?v={digest}"))
    }

    /// Writes the brand as custom properties. A color and a digest are only made of `#` and
    /// hexadecimal digits, so nothing in it can end its declaration.
    fn stylesheet(&self) -> String {
        let color = self.color.as_ref().map(|color| {
            let color = color.as_str();

            format!("--λ-color-primary:{color};")
        });
        let logo = self.logo_address().map(|address| {
            format!("--identity-logo:url(\"{address}\");--identity-logo-display:block;")
        });

        format!(
            ":root{{{}{}}}",
            color.unwrap_or_default(),
            logo.unwrap_or_default()
        )
    }
}

/// Reads the brand from a row.
impl From<&mut hiqlite::Row<'_>> for Brand {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let color: Option<String> = row.get("primary_color");

        Self {
            color: color.and_then(|color| color.parse().ok()),
            logo: row.get("logo_digest"),
        }
    }
}

/// Returns the brand: what the settings fix, and what is stored for the rest.
///
/// It reads the copy of this instance and keeps nothing in memory, so a change is there at the
/// next request.
pub(crate) async fn current(
    store: &store::Store,
    settings: &config::Settings,
) -> Result<Brand, Error> {
    let query = sql!("SELECT primary_color, logo_digest FROM brand");
    let read = store.client().query_map(query, params!()).await;
    let mut rows: Vec<Brand> = read.map_err(Error::Store)?;
    let stored = rows.pop().unwrap_or_default();

    Ok(Brand {
        color: settings.primary_color.clone().or(stored.color),
        logo: settings.logo.as_ref().map(Logo::digest).or(stored.logo),
    })
}

/// What a change does to one value. A field of a body that is left out keeps it, so such a
/// field has `#[serde(default)]`, and `null` removes it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Field<T> {
    /// The value stays as it is.
    #[default]
    Keep,

    /// The value goes away.
    Remove,

    /// This is the value from now on.
    Set(T),
}

/// Reads and converts what a change does.
impl<T> Field<T> {
    /// Returns whether anything changes.
    pub(crate) fn is_change(&self) -> bool {
        !matches!(self, Self::Keep)
    }

    /// Converts a new value, and leaves the rest as it is.
    ///
    /// # Errors
    ///
    /// Returns the error of `convert`.
    pub(crate) fn try_map<U, E>(
        self,
        convert: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<Field<U>, E> {
        match self {
            Self::Keep => Ok(Field::Keep),
            Self::Remove => Ok(Field::Remove),
            Self::Set(value) => convert(value).map(Field::Set),
        }
    }

    /// Returns the new value, or `None` without one.
    fn into_value(self) -> Option<T> {
        match self {
            Self::Set(value) => Some(value),
            Self::Keep | Self::Remove => None,
        }
    }
}

/// Reads a field that is there: a value, or `null`.
impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for Field<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Option::deserialize(deserializer)?;

        Ok(value.map_or(Self::Remove, Self::Set))
    }
}

/// What to change.
#[derive(Debug, Default)]
pub(crate) struct Change {
    /// The primary color.
    pub(crate) color: Field<Color>,

    /// The logo.
    pub(crate) logo: Field<Logo>,
}

/// Stores a change, and returns the brand after it.
///
/// The caller refuses what the settings fix. Were it stored, it would show only once the
/// setting is gone.
pub(crate) async fn change(
    store: &store::Store,
    settings: &config::Settings,
    change: Change,
) -> Result<Brand, Error> {
    let mut brand = current(store, settings).await?;

    let update = sql!(
        "UPDATE brand SET
            primary_color = CASE WHEN ?1 THEN ?2 ELSE primary_color END,
            logo = CASE WHEN ?3 THEN ?4 ELSE logo END,
            logo_digest = CASE WHEN ?3 THEN ?5 ELSE logo_digest END"
    );

    let has_color = change.color.is_change();
    let has_logo = change.logo.is_change();
    let color = change.color.into_value();
    let logo = change.logo.into_value();
    let digest = logo.as_ref().map(Logo::digest);

    let parameters = params!(
        has_color,
        color.as_ref().map(|color| color.0.clone()),
        has_logo,
        logo.map(|logo| logo.0),
        digest.clone()
    );

    let written = store.client().execute(update, parameters).await;

    written.map_err(Error::Store)?;

    // The copy here can trail the leader by a moment, so the answer is not read back.
    if has_color {
        brand.color = color;
    }

    if has_logo {
        brand.logo = digest;
    }

    Ok(brand)
}

/// The logo in a row.
struct Stored(Option<Vec<u8>>);

/// Reads the bytes of the logo.
impl From<&mut hiqlite::Row<'_>> for Stored {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self(row.get("logo"))
    }
}

/// Returns the logo itself, from the settings or from the store.
async fn logo(state: &server::State) -> Result<Option<Logo>, Error> {
    if let Some(logo) = &state.settings().logo {
        return Ok(Some(logo.clone()));
    }

    let query = sql!("SELECT logo FROM brand");
    let read = state.store().client().query_map(query, params!()).await;
    let mut rows: Vec<Stored> = read.map_err(Error::Store)?;

    Ok(rows.pop().and_then(|Stored(bytes)| bytes).map(Logo))
}

/// Returns the routes that give the pages their brand.
///
/// # Examples
///
/// ```
/// let routes = identity::brand::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(STYLESHEET_PATH, routing::get(stylesheet))
        .route(LOGO_PATH, routing::get(serve_logo))
}

/// Answers `GET /assets/brand.css`. No browser keeps it, so a change shows at the next page.
///
/// A page without its brand still signs people in, so a failure is logged and answered with a
/// stylesheet that sets nothing.
async fn stylesheet(extract::State(state): extract::State<server::State>) -> impl IntoResponse {
    let brand = current(state.store(), state.settings()).await;

    let brand = brand.unwrap_or_else(|error| {
        tracing::error!(error = %error, cause = ?std::error::Error::source(&error), "reading the brand failed");

        Brand::default()
    });

    let headers = [(header::CONTENT_TYPE, "text/css; charset=utf-8")];

    (headers, brand.stylesheet())
}

/// The query of the address of the logo.
#[derive(serde::Deserialize)]
struct Version {
    /// The digest of the logo the page asks for.
    v: Option<String>,
}

/// Answers `GET /assets/logo`, with a 404 when there is none.
///
/// A browser keeps it for good under the digest that is its own. An instance that has not
/// heard of a new logo yet answers its address with the old one, which must not stay.
async fn serve_logo(
    extract::State(state): extract::State<server::State>,
    extract::Query(version): extract::Query<Version>,
) -> response::Response {
    let logo = match logo(&state).await {
        Ok(Some(logo)) => logo,
        Ok(None) => return http::StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!(error = %error, cause = ?std::error::Error::source(&error), "reading the logo failed");

            return http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let is_current = version.v.is_some_and(|version| version == logo.digest());
    let cache = if is_current {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };

    let headers = [
        (header::CONTENT_TYPE, logo.media_type()),
        (
            header::CONTENT_SECURITY_POLICY,
            LOGO_CONTENT_SECURITY_POLICY,
        ),
        (header::CACHE_CONTROL, cache),
    ];

    (headers, logo.0).into_response()
}

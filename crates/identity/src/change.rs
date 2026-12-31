//! What a change does to one value that can also be absent, and what a field that cannot have its
//! value answers.

/// What a change does to one value. A field of a body that is left out keeps it, so such a
/// field has `#[serde(default)]`, and `null` removes it.
///
/// # Examples
///
/// ```
/// use identity::change;
///
/// #[derive(serde::Deserialize)]
/// struct Body {
///     #[serde(default)]
///     color: change::Field<String>,
/// }
///
/// let left_out: Body = serde_json::from_str("{}")?;
/// let removed: Body = serde_json::from_str(r#"{ "color": null }"#)?;
///
/// assert_eq!(left_out.color, change::Field::Keep);
/// assert_eq!(removed.color, change::Field::Remove);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Field<T> {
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
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::change;
    ///
    /// assert!(change::Field::Set(1).is_change());
    /// assert!(!change::Field::<u8>::Keep.is_change());
    /// ```
    pub fn is_change(&self) -> bool {
        !matches!(self, Self::Keep)
    }

    /// Returns what a value is after the change.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::change;
    ///
    /// assert_eq!(change::Field::Keep.over(Some(1)), Some(1));
    /// assert_eq!(change::Field::Remove.over(Some(1)), None);
    /// assert_eq!(change::Field::Set(2).over(Some(1)), Some(2));
    /// ```
    #[must_use]
    pub fn over(self, before: Option<T>) -> Option<T> {
        match self {
            Self::Keep => before,
            Self::Remove => None,
            Self::Set(value) => Some(value),
        }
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
    pub(crate) fn into_value(self) -> Option<T> {
        self.over(None)
    }
}

/// Reads a field that is there: a value, or `null`.
impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for Field<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Option::deserialize(deserializer)?;

        Ok(value.map_or(Self::Remove, Self::Set))
    }
}

/// A field that cannot have its value.
///
/// # Examples
///
/// ```
/// let error = identity::change::InvalidError::new("scopes", "must have `openid`");
///
/// assert_eq!(error.field, "scopes");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{field}` {reason}")]
pub struct InvalidError {
    /// The name of the field in the API.
    pub field: &'static str,

    /// What is wrong with it.
    pub reason: String,
}

/// Provides the constructor.
impl InvalidError {
    /// Names a field and what is wrong with it.
    ///
    /// # Examples
    ///
    /// ```
    /// let error = identity::change::InvalidError::new("name", "is empty");
    ///
    /// assert_eq!(error.reason, "is empty");
    /// ```
    pub fn new(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }
}

/// Trims a text and checks its length and its characters.
pub(crate) fn check_text(
    field: &'static str,
    text: &str,
    most: usize,
) -> std::result::Result<String, InvalidError> {
    let text = text.trim();

    if text.is_empty() {
        return Err(InvalidError::new(field, "is empty"));
    }

    if text.chars().count() > most {
        return Err(InvalidError::new(
            field,
            format!("has more than {most} characters"),
        ));
    }

    if text.contains(char::is_control) {
        return Err(InvalidError::new(field, "has a control character"));
    }

    Ok(text.to_owned())
}

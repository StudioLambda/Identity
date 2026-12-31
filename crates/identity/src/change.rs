//! What a change does to one value that can also be absent.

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

//! Everything Identity does with secrets, so no other module reaches for a crypto crate.
//!
//! - [`Token`] is a bearer secret Identity hands out: a session id, an authorization code, a
//!   refresh token, a client secret, a one-time link. It is 256 random bits as URL-safe text.
//! - [`Digest`] is what the store keeps of a token: its SHA-256. A token is random, so a
//!   plain digest is enough, and a leaked database gives no token back.
//! - [`Hook`] signs the calls to a webhook, with a secret that the receiver has too.
//! - [`seal`] and [`open`] protect what must be read back, signing keys and TOTP secrets,
//!   with XChaCha20-Poly1305 under the master key from the settings.
//!
//! No type here prints its content with `Debug`, and each one clears its memory on drop.

use std::fmt;

use base64::Engine;
use chacha20poly1305::KeyInit;
use chacha20poly1305::aead::Aead;
use hmac::Mac;
use sha2::Digest as _;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::config;

/// The number of random bytes in a [`Token`]: 256 bits.
pub const TOKEN_BYTES: usize = 32;

/// The length of a [`Token`] as text: 32 bytes in unpadded URL-safe base64.
pub const TOKEN_LENGTH: usize = 43;

/// The id of the master key, the first byte of a sealed value.
///
/// There is one master key today. When a second one arrives for rotation, this byte tells
/// [`open`] which key sealed a value, so old values stay readable while new ones move over.
const KEY_ID: u8 = 1;

/// The length of the random nonce of XChaCha20-Poly1305. It is long enough to draw at
/// random on every instance, with no counter to share between them.
const NONCE_BYTES: usize = 24;

/// The unpadded URL-safe base64 that tokens, JWKs and JWTs all use.
const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The result of an operation on a secret.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a secret could not be made, sealed or opened.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::secret;
///
/// let key = config::MasterKey::new([7; 32]);
/// let error = secret::open(&key, "totp", b"too short").unwrap_err();
///
/// assert_eq!(error, secret::Error::Malformed);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The operating system returned no random bytes.
    #[error("reading random bytes: {0}")]
    Random(String),

    /// The cipher refused to encrypt, which only an absurdly large value can cause.
    #[error("sealing a value")]
    Seal,

    /// A sealed value is too short or names a master key this binary does not know.
    #[error("the sealed value is malformed")]
    Malformed,

    /// The value was not sealed with this key and context, or it was changed since.
    #[error("the sealed value does not open with this key and context")]
    Open,
}

/// Fills a buffer with random bytes from the operating system.
///
/// # Errors
///
/// Returns [`Error::Random`] when the system has no randomness to give.
///
/// # Examples
///
/// ```
/// use identity::secret;
///
/// let mut bytes = [0_u8; 16];
/// secret::random(&mut bytes)?;
/// # Ok::<(), secret::Error>(())
/// ```
pub fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|error| Error::Random(error.to_string()))
}

/// Encodes bytes as unpadded URL-safe base64, the encoding of tokens, JWKs and JWTs.
///
/// # Examples
///
/// ```
/// use identity::secret;
///
/// assert_eq!(secret::encode(&[0xfb, 0xff]), "-_8");
/// ```
pub fn encode(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Decodes unpadded URL-safe base64, or returns `None` when the text is not that.
///
/// # Examples
///
/// ```
/// use identity::secret;
///
/// assert_eq!(secret::decode("-_8"), Some(vec![0xfb, 0xff]));
/// assert_eq!(secret::decode("not base64!"), None);
/// ```
pub fn decode(text: &str) -> Option<Vec<u8>> {
    BASE64.decode(text).ok()
}

/// A bearer secret: 256 random bits as 43 characters of URL-safe text.
///
/// Whoever holds the text holds the right it stands for, so it is shown once to the party
/// it is for and only its [`Digest`] is stored.
///
/// # Examples
///
/// ```
/// use identity::secret;
///
/// let token = secret::Token::generate()?;
///
/// assert_eq!(token.expose().len(), secret::TOKEN_LENGTH);
/// assert_eq!(format!("{token:?}"), "Token(..)");
/// assert_eq!(token.digest(), secret::Digest::of(token.expose()));
/// # Ok::<(), secret::Error>(())
/// ```
#[derive(Clone)]
pub struct Token(String);

/// Provides creation of a token and the two things done with one.
impl Token {
    /// Draws a new token from the random source of the operating system.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when the system has no randomness to give.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// let first = secret::Token::generate()?;
    /// let second = secret::Token::generate()?;
    ///
    /// assert_ne!(first.expose(), second.expose());
    /// # Ok::<(), secret::Error>(())
    /// ```
    pub fn generate() -> Result<Self> {
        let mut bytes = [0_u8; TOKEN_BYTES];

        random(&mut bytes)?;

        let text = encode(&bytes);

        bytes.zeroize();

        Ok(Self(text))
    }

    /// Returns the secret text, to hand to the one party it is for.
    ///
    /// The name is a warning: the result must never reach a log or the store.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// let token = secret::Token::generate()?;
    /// let cookie = format!("session={}", token.expose());
    /// # let _ = cookie;
    /// # Ok::<(), secret::Error>(())
    /// ```
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns the digest to store in place of the token.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// let token = secret::Token::generate()?;
    ///
    /// assert_eq!(token.digest().to_hex().len(), 64);
    /// # Ok::<(), secret::Error>(())
    /// ```
    pub fn digest(&self) -> Digest {
        Digest::of(&self.0)
    }
}

/// Hides the secret text from every formatted output.
impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

/// Clears the secret text from memory when the token is dropped.
impl Drop for Token {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The SHA-256 of a secret text, which is what the store keeps and looks rows up by.
///
/// Two digests compare in constant time, so the time a comparison takes says nothing about
/// how many leading bytes matched.
///
/// # Examples
///
/// ```
/// use identity::secret;
///
/// let stored = secret::Digest::of("a presented secret");
///
/// assert_eq!(stored, secret::Digest::of("a presented secret"));
/// assert_ne!(stored, secret::Digest::of("another secret"));
/// assert_eq!(secret::Digest::from_hex(&stored.to_hex()), Some(stored));
/// ```
#[derive(Clone, Copy)]
pub struct Digest([u8; 32]);

/// Provides hashing of a presented secret and the text form the store holds.
impl Digest {
    /// Hashes a secret text, as presented by a client or as just generated.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// let digest = secret::Digest::of("");
    ///
    /// assert!(digest.to_hex().starts_with("e3b0c442"));
    /// ```
    pub fn of(text: &str) -> Self {
        Self(sha2::Sha256::digest(text.as_bytes()).into())
    }

    /// Returns the 32 bytes of the digest.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// assert_eq!(secret::Digest::of("x").as_bytes().len(), 32);
    /// ```
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the digest as 64 lowercase hexadecimal characters, the form in the store.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// assert_eq!(secret::Digest::of("x").to_hex().len(), 64);
    /// ```
    pub fn to_hex(&self) -> String {
        use fmt::Write;

        self.0
            .iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                // Writing to a `String` cannot fail.
                let _ = write!(hex, "{byte:02x}");

                hex
            })
    }

    /// Parses the 64 hexadecimal characters the store holds, or returns `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// assert!(secret::Digest::from_hex("abc").is_none());
    /// ```
    pub fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }

        let mut bytes = [0_u8; 32];

        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
        }

        Some(Self(bytes))
    }
}

/// Compares two digests in constant time.
impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// States that digest equality is a full equivalence.
impl Eq for Digest {}

/// Prints a digest as its hexadecimal text. A digest is not a secret: it is what is stored.
impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Digest({})", self.to_hex())
    }
}

/// What the text of a [`Hook`] starts with.
const HOOK_PREFIX: &str = "whsec_";

/// The secret of a webhook, in the format of Standard Webhooks. The receiver has it too, and
/// checks with it that a call is from here.
///
/// # Examples
///
/// The example of the specification:
///
/// ```
/// use identity::secret;
///
/// let hook = secret::Hook::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
/// let signature = hook.sign(
///     "msg_p5jXN8AQM9LWM0D4loKWxJek",
///     1_614_265_330,
///     r#"{"test": 2432232314}"#,
/// )?;
///
/// assert_eq!(signature, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
/// # Ok::<(), secret::Error>(())
/// ```
pub struct Hook(Vec<u8>);

/// Provides making, reading and using the secret.
impl Hook {
    /// Draws a new secret.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when the system has no randomness to give.
    ///
    /// # Examples
    ///
    /// ```
    /// let hook = identity::secret::Hook::generate()?;
    ///
    /// assert!(hook.expose().starts_with("whsec_"));
    /// # Ok::<(), identity::secret::Error>(())
    /// ```
    pub fn generate() -> Result<Self> {
        let mut bytes = vec![0; TOKEN_BYTES];

        random(&mut bytes)?;

        Ok(Self(bytes))
    }

    /// Reads the text that a receiver has, or returns `None` when it is not one.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::secret::Hook::parse("a password").is_none());
    /// ```
    pub fn parse(text: &str) -> Option<Self> {
        let encoded = text.strip_prefix(HOOK_PREFIX)?;

        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()
            .map(Self)
    }

    /// Takes the bytes of a secret that was sealed.
    pub(crate) fn from_opened(opened: &Opened) -> Self {
        Self(opened.expose().to_vec())
    }

    /// Returns the bytes to seal.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the text for the receiver. It must never reach a log or the store.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::secret;
    ///
    /// let text = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    ///
    /// assert_eq!(secret::Hook::parse(text).unwrap().expose(), text);
    /// ```
    pub fn expose(&self) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&self.0);

        format!("{HOOK_PREFIX}{encoded}")
    }

    /// Signs a call: its id, when it is made in Unix seconds, and its body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Seal`] when the key cannot be used, which no length of it causes.
    ///
    /// # Examples
    ///
    /// ```
    /// let hook = identity::secret::Hook::generate()?;
    ///
    /// assert!(hook.sign("1", 0, "{}")?.starts_with("v1,"));
    /// # Ok::<(), identity::secret::Error>(())
    /// ```
    pub fn sign(&self, id: &str, timestamp: i64, body: &str) -> Result<String> {
        let mut code = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&self.0)
            .map_err(|_| Error::Seal)?;

        code.update(format!("{id}.{timestamp}.{body}").as_bytes());

        let signature = code.finalize().into_bytes();
        let encoded = base64::engine::general_purpose::STANDARD.encode(signature);

        Ok(format!("v1,{encoded}"))
    }
}

/// Hides the secret from every formatted output.
impl fmt::Debug for Hook {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Hook(..)")
    }
}

/// Clears the secret from memory when it is dropped.
impl Drop for Hook {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Bytes that were sealed and are open again: a private key or a TOTP secret.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::secret;
///
/// let key = config::MasterKey::new([7; 32]);
/// let sealed = secret::seal(&key, "example", b"plain")?;
/// let opened = secret::open(&key, "example", &sealed)?;
///
/// assert_eq!(opened.expose(), b"plain");
/// assert_eq!(format!("{opened:?}"), "Opened(..)");
/// # Ok::<(), secret::Error>(())
/// ```
pub struct Opened(Vec<u8>);

/// Provides access to opened bytes.
impl Opened {
    /// Returns the plain bytes. They must not be logged or stored as they are.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::secret;
    ///
    /// let key = config::MasterKey::new([7; 32]);
    /// let sealed = secret::seal(&key, "example", &[1, 2, 3])?;
    ///
    /// assert_eq!(secret::open(&key, "example", &sealed)?.expose(), &[1, 2, 3]);
    /// # Ok::<(), secret::Error>(())
    /// ```
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// Hides the plain bytes from every formatted output.
impl fmt::Debug for Opened {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Opened(..)")
    }
}

/// Clears the plain bytes from memory when the value is dropped.
impl Drop for Opened {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Encrypts `plain` under the master key, bound to `context`.
///
/// The context says what the value is and whose, such as `signing_key:<key id>`. It is not
/// stored: [`open`] must be given the same one. That stops a sealed value from being moved
/// to another row or column and opened there.
///
/// The result is one byte of key id, 24 bytes of random nonce, then the ciphertext with its
/// authentication tag.
///
/// # Errors
///
/// Returns [`Error::Random`] when the system has no randomness for the nonce, and
/// [`Error::Seal`] when the cipher refuses the value.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::secret;
///
/// let key = config::MasterKey::new([7; 32]);
/// let first = secret::seal(&key, "totp:user-1", b"JBSWY3DPEHPK3PXP")?;
/// let second = secret::seal(&key, "totp:user-1", b"JBSWY3DPEHPK3PXP")?;
///
/// assert_ne!(first, second);
/// # Ok::<(), secret::Error>(())
/// ```
pub fn seal(key: &config::MasterKey, context: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0_u8; NONCE_BYTES];

    random(&mut nonce)?;

    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.bytes().into());
    let payload = chacha20poly1305::aead::Payload {
        msg: plain,
        aad: context.as_bytes(),
    };
    let ciphertext = cipher
        .encrypt(&nonce.into(), payload)
        .map_err(|_| Error::Seal)?;
    let mut sealed = Vec::with_capacity(1 + NONCE_BYTES + ciphertext.len());

    sealed.push(KEY_ID);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);

    Ok(sealed)
}

/// Decrypts a value made by [`seal`] with the same key and context.
///
/// # Errors
///
/// Returns [`Error::Malformed`] when the value is too short to be sealed or names an
/// unknown key id, and [`Error::Open`] when the key or the context differs or any byte was
/// changed.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::secret;
///
/// let key = config::MasterKey::new([7; 32]);
/// let sealed = secret::seal(&key, "signing_key:a", b"private")?;
///
/// assert_eq!(secret::open(&key, "signing_key:b", &sealed).unwrap_err(), secret::Error::Open);
/// # Ok::<(), secret::Error>(())
/// ```
pub fn open(key: &config::MasterKey, context: &str, sealed: &[u8]) -> Result<Opened> {
    let opened = decrypt(key.bytes(), context, sealed);

    // The cipher proves which key is the right one, so trying both is safe.
    match (opened, key.other_bytes()) {
        (Err(Error::Open), Some(other)) => decrypt(other, context, sealed),
        (opened, _) => opened,
    }
}

/// Tells whether the first of the two master keys opens a value, so that nothing about it
/// needs the other one.
pub(crate) fn opens_first(key: &config::MasterKey, context: &str, sealed: &[u8]) -> bool {
    decrypt(key.bytes(), context, sealed).is_ok()
}

/// Opens a value with one key.
fn decrypt(key: &[u8; 32], context: &str, sealed: &[u8]) -> Result<Opened> {
    let Some((&key_id, rest)) = sealed.split_first() else {
        return Err(Error::Malformed);
    };

    let Some((nonce, ciphertext)) = rest.split_at_checked(NONCE_BYTES) else {
        return Err(Error::Malformed);
    };

    if key_id != KEY_ID {
        return Err(Error::Malformed);
    }

    let nonce: [u8; NONCE_BYTES] = nonce.try_into().map_err(|_| Error::Malformed)?;
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let payload = chacha20poly1305::aead::Payload {
        msg: ciphertext,
        aad: context.as_bytes(),
    };
    let plain = cipher
        .decrypt(&nonce.into(), payload)
        .map_err(|_| Error::Open)?;

    Ok(Opened(plain))
}

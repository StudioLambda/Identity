//! Secrets: tokens, digests and sealing under the master key.

use identity::config;
use identity::secret;

/// The master key the tests seal with.
fn key() -> config::MasterKey {
    config::MasterKey::new([7; 32])
}

#[test]
fn tokens_never_match() {
    let tokens: Vec<secret::Token> = (0..64)
        .map(|_| secret::Token::generate().unwrap())
        .collect();
    let mut texts: Vec<&str> = tokens.iter().map(secret::Token::expose).collect();

    texts.sort_unstable();
    texts.dedup();

    assert_eq!(texts.len(), 64);
}

#[test]
fn token_is_43_url_safe_characters() {
    let token = secret::Token::generate().unwrap();
    let url_safe =
        |character: char| character.is_ascii_alphanumeric() || character == '-' || character == '_';

    assert_eq!(token.expose().len(), secret::TOKEN_LENGTH);
    assert!(token.expose().chars().all(url_safe));
    assert_eq!(
        secret::decode(token.expose()).unwrap().len(),
        secret::TOKEN_BYTES
    );
}

#[test]
fn secrets_do_not_print_their_content() {
    let token = secret::Token::generate().unwrap();
    let sealed = secret::seal(&key(), "context", b"private bytes").unwrap();
    let opened = secret::open(&key(), "context", &sealed).unwrap();
    let printed = format!("{token:?} {opened:?} {:?}", key());

    assert_eq!(printed, "Token(..) Opened(..) MasterKey(..)");
}

#[test]
fn digest_is_the_sha_256_of_the_text() {
    let digest = secret::Digest::of("abc");

    assert_eq!(
        digest.to_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn digest_round_trips_through_its_stored_text() {
    let digest = secret::Token::generate().unwrap().digest();

    assert_eq!(secret::Digest::from_hex(&digest.to_hex()), Some(digest));
}

#[test]
fn digest_rejects_text_that_is_not_64_hexadecimal_characters() {
    for text in [
        "",
        "abc",
        &"zz".repeat(32),
        &"ab".repeat(33),
        &"é".repeat(32),
    ] {
        assert!(secret::Digest::from_hex(text).is_none(), "{text}");
    }
}

#[test]
fn sealed_value_opens_with_the_same_key_and_context() {
    let sealed = secret::seal(&key(), "signing_key:1", b"a private key").unwrap();
    let opened = secret::open(&key(), "signing_key:1", &sealed).unwrap();

    assert_eq!(opened.expose(), b"a private key");
    assert!(!sealed.windows(13).any(|window| window == b"a private key"));
}

#[test]
fn sealing_twice_gives_different_bytes() {
    let first = secret::seal(&key(), "context", b"same").unwrap();
    let second = secret::seal(&key(), "context", b"same").unwrap();

    assert_ne!(first, second);
}

#[test]
fn opening_with_the_wrong_key_fails() {
    let sealed = secret::seal(&key(), "context", b"private").unwrap();
    let other = config::MasterKey::new([8; 32]);

    assert_eq!(
        secret::open(&other, "context", &sealed).unwrap_err(),
        secret::Error::Open
    );
}

#[test]
fn opening_with_another_context_fails() {
    let sealed = secret::seal(&key(), "totp:user-1", b"private").unwrap();

    assert_eq!(
        secret::open(&key(), "totp:user-2", &sealed).unwrap_err(),
        secret::Error::Open
    );
}

#[test]
fn a_changed_byte_fails_wherever_it_is() {
    let sealed = secret::seal(&key(), "context", b"private").unwrap();

    for index in 1..sealed.len() {
        let mut changed = sealed.clone();
        changed[index] ^= 1;

        assert_eq!(
            secret::open(&key(), "context", &changed).unwrap_err(),
            secret::Error::Open,
            "byte {index}"
        );
    }
}

#[test]
fn malformed_sealed_values_are_refused() {
    let sealed = secret::seal(&key(), "context", b"private").unwrap();
    let mut unknown_key = sealed.clone();
    unknown_key[0] = 2;

    for value in [&[][..], &[1], &sealed[..24], &unknown_key] {
        assert_eq!(
            secret::open(&key(), "context", value).unwrap_err(),
            secret::Error::Malformed
        );
    }
}

#[test]
fn an_empty_value_can_be_sealed() {
    let sealed = secret::seal(&key(), "context", b"").unwrap();

    assert_eq!(
        secret::open(&key(), "context", &sealed).unwrap().expose(),
        b""
    );
}

#[test]
fn both_master_keys_open_and_the_first_one_seals() {
    let next = config::MasterKey::new([8; 32]);
    let before = secret::seal(&key(), "row:1", b"value").unwrap();
    let pair = next.clone().with_other(&key());
    let after = secret::seal(&pair, "row:1", b"value").unwrap();

    assert_eq!(
        secret::open(&pair, "row:1", &before).unwrap().expose(),
        b"value"
    );
    assert_eq!(
        secret::open(&next, "row:1", &after).unwrap().expose(),
        b"value"
    );
    assert!(secret::open(&key(), "row:1", &after).is_err());
    assert!(secret::open(&pair, "row:2", &before).is_err());
}

//! Passwords: the policy, hashing, verifying and the limit on work at once.

use std::time::Duration;

use identity::password;

/// A cost small enough for tests: the least memory Argon2 accepts, one pass.
fn cheap() -> password::Cost {
    password::Cost::new(8, 1, 1).unwrap_or_default()
}

/// A hasher with the cheap cost.
fn hasher() -> password::Hasher {
    password::Hasher::new(cheap())
}

#[test]
fn password_alone_needs_fifteen_characters() {
    assert_eq!(
        password::check("fourteen chars", false),
        Err(password::Weakness::TooShort(15))
    );
    assert_eq!(password::check("fifteen chars!!", false), Ok(()));
}

#[test]
fn password_with_a_second_factor_needs_eight_characters() {
    assert_eq!(
        password::check("seven c", true),
        Err(password::Weakness::TooShort(8))
    );
    assert_eq!(password::check("eight ch", true), Ok(()));
}

#[test]
fn long_passwords_are_accepted_up_to_the_limit() {
    assert_eq!(password::check(&"a".repeat(64), false), Ok(()));
    assert_eq!(password::check(&"a b".repeat(85), false), Ok(()));
    assert_eq!(
        password::check(&"a".repeat(257), false),
        Err(password::Weakness::TooLong)
    );
}

#[test]
fn no_composition_is_required() {
    for password in [
        "alllowercaseletters",
        "               ",
        "1234567890987654321",
    ] {
        assert_eq!(password::check(password, false), Ok(()), "{password:?}");
    }
}

#[test]
fn common_passwords_are_refused_in_any_case() {
    for password in [
        "password",
        "PASSWORD",
        "Password1",
        "12345678",
        "qwertyuiop",
        "zxcvbnm1",
    ] {
        assert_eq!(
            password::check(password, true),
            Err(password::Weakness::Common),
            "{password}"
        );
    }
}

#[test]
fn length_counts_characters_not_bytes() {
    // Eight characters, 24 bytes.
    assert_eq!(password::check("日本語のパスワード", true), Ok(()));

    // Seven characters, 28 bytes.
    assert_eq!(
        password::check("🔑🔑🔑🔑🔑🔑🔑", true),
        Err(password::Weakness::TooShort(8))
    );
}

#[test]
fn cost_outside_what_argon2_accepts_is_refused() {
    assert!(matches!(
        password::Cost::new(1, 1, 1),
        Err(password::Error::Cost(_))
    ));
    assert!(matches!(
        password::Cost::new(64, 0, 1),
        Err(password::Error::Cost(_))
    ));
}

#[tokio::test]
async fn hash_is_a_phc_string_with_its_own_salt() {
    let hasher = hasher();
    let first = hasher.hash("correct horse battery staple").await.unwrap();
    let second = hasher.hash("correct horse battery staple").await.unwrap();

    assert!(first.starts_with("$argon2id$v=19$m=8,t=1,p=1$"), "{first}");
    assert_ne!(first, second);
}

#[tokio::test]
async fn right_password_matches_and_a_wrong_one_does_not() {
    let hasher = hasher();
    let hash = hasher.hash("correct horse battery staple").await.unwrap();
    let right = hasher
        .verify("correct horse battery staple", Some(&hash))
        .await
        .unwrap();
    let wrong = hasher
        .verify("correct horse battery stapl", Some(&hash))
        .await
        .unwrap();

    assert_eq!(right, password::Verdict::Match);
    assert_eq!(wrong, password::Verdict::Mismatch);
}

#[tokio::test]
async fn unicode_password_round_trips() {
    let hasher = hasher();
    let hash = hasher.hash("pässwörter sind toll 🔑").await.unwrap();

    assert!(
        hasher
            .verify("pässwörter sind toll 🔑", Some(&hash))
            .await
            .unwrap()
            .is_match()
    );
    assert!(
        !hasher
            .verify("passworter sind toll 🔑", Some(&hash))
            .await
            .unwrap()
            .is_match()
    );
}

#[tokio::test]
async fn hash_made_with_a_weaker_cost_asks_for_a_rehash() {
    let old = hasher().hash("correct horse battery staple").await.unwrap();
    let stronger = password::Hasher::new(password::Cost::new(16, 2, 1).unwrap());
    let right = stronger
        .verify("correct horse battery staple", Some(&old))
        .await
        .unwrap();
    let wrong = stronger
        .verify("something else entirely", Some(&old))
        .await
        .unwrap();

    assert_eq!(right, password::Verdict::MatchNeedsRehash);
    assert_eq!(wrong, password::Verdict::Mismatch);

    let fresh = stronger.hash("correct horse battery staple").await.unwrap();
    let again = stronger
        .verify("correct horse battery staple", Some(&fresh))
        .await
        .unwrap();

    assert_eq!(again, password::Verdict::Match);
}

#[tokio::test]
async fn hash_made_by_the_default_cost_verifies() {
    // Made with m=19456, t=2, p=1, the cost a deployment runs with.
    let hasher = password::Hasher::new(password::Cost::default());
    let hash = hasher.hash("correct horse battery staple").await.unwrap();

    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{hash}"
    );
    assert_eq!(
        hasher
            .verify("correct horse battery staple", Some(&hash))
            .await
            .unwrap(),
        password::Verdict::Match
    );
}

#[tokio::test]
async fn stored_hash_that_is_not_a_phc_string_is_an_error() {
    let error = hasher()
        .verify("anything at all", Some("not a hash"))
        .await
        .unwrap_err();

    assert!(matches!(error, password::Error::Malformed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_user_costs_a_hash_and_never_matches() {
    // Heavy enough that a hash is seen running by the watcher below.
    let hasher = password::Hasher::new(password::Cost::new(32 * 1024, 2, 1).unwrap());
    let observed = hasher.clone();

    let watcher = tokio::spawn(async move {
        let mut seen = 0;

        while seen == 0 {
            seen = observed.running();
            tokio::task::yield_now().await;
        }

        seen
    });

    // The first call also makes the decoy. The second one is the plain case.
    for _ in 0..2 {
        let verdict = hasher.verify("whatever was typed", None).await.unwrap();

        assert_eq!(verdict, password::Verdict::Mismatch);
    }

    let seen = tokio::time::timeout(Duration::from_secs(10), watcher).await;

    assert_eq!(seen.unwrap().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_more_hashes_run_at_once_than_the_limit() {
    let cost = password::Cost::new(16 * 1024, 2, 1).unwrap();
    let hasher = password::Hasher::new(cost).with_concurrency(2);
    let observed = hasher.clone();
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();

    let watcher = tokio::spawn(async move {
        let mut peak = 0;

        while stopped.try_recv().is_err() {
            peak = peak.max(observed.running());
            tokio::task::yield_now().await;
        }

        peak
    });

    let tasks = (0..12).map(|index| {
        let hasher = hasher.clone();

        tokio::spawn(async move {
            hasher
                .hash(&format!("a long enough password {index}"))
                .await
        })
    });

    for hash in futures_util::future::join_all(tasks).await {
        assert!(hash.unwrap().is_ok());
    }

    stop.send(()).unwrap();

    // Twelve were asked for at once. Two ran side by side, and never three.
    assert_eq!(watcher.await.unwrap(), 2);
    assert_eq!(hasher.running(), 0);
}

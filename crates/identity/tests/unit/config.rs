//! Settings: what the builder and the environment reader accept and refuse.

use std::collections::HashMap;
use std::time::Duration;

use identity::backup;
use identity::config;

use crate::common;

/// The variables of a valid single node, to change one at a time.
fn variables() -> HashMap<&'static str, String> {
    HashMap::from([
        (config::ISSUER, "https://id.example.com".to_owned()),
        (config::MASTER_KEY, "ab".repeat(32)),
    ])
}

/// The variables of a valid member of a cluster of three.
fn cluster_variables() -> HashMap<&'static str, String> {
    let mut variables = variables();
    let nodes = "1 10.0.0.1:8100 10.0.0.1:8200\n2 10.0.0.2:8100 10.0.0.2:8200\n3 10.0.0.3:8100 10.0.0.3:8200";

    variables.insert(config::NODE_ID, "2".to_owned());
    variables.insert(config::NODES, nodes.to_owned());
    variables.insert(config::SECRET_RAFT, "raft-secret-0123456789".to_owned());
    variables.insert(config::SECRET_STORE, "store-secret-0123456789".to_owned());

    variables
}

/// Reads settings from a map in place of the process environment.
fn read(variables: &HashMap<&'static str, String>) -> config::Result<config::Settings> {
    config::Settings::from_variables(|name| variables.get(name).cloned())
}

#[test]
fn environment_with_only_required_variables_uses_defaults() {
    let settings = read(&variables()).unwrap();

    assert_eq!(settings.issuer, "https://id.example.com");
    assert_eq!(settings.data_dir.to_str(), Some(config::DEFAULT_DATA_DIR));
    assert_eq!(settings.listen, config::DEFAULT_LISTEN);
    assert_eq!(settings.access_token_ttl, config::DEFAULT_ACCESS_TOKEN_TTL);
    assert_eq!(
        settings.authorization_code_ttl,
        config::DEFAULT_AUTHORIZATION_CODE_TTL
    );
    assert_eq!(settings.session_ttl, config::DEFAULT_SESSION_TTL);
    assert_eq!(settings.session_idle_ttl, config::DEFAULT_SESSION_IDLE_TTL);
    assert_eq!(settings.trusted_proxies.len(), 0);
    assert_eq!(
        settings.address_request_limit,
        config::DEFAULT_ADDRESS_REQUEST_LIMIT
    );
    assert_eq!(settings.cleanup_interval, config::DEFAULT_CLEANUP_INTERVAL);
    assert_eq!(
        settings.cleanup_batch_size,
        config::DEFAULT_CLEANUP_BATCH_SIZE
    );
    assert!(settings.cluster.is_none());
}

#[test]
fn environment_reads_every_optional_variable() {
    let mut variables = variables();

    variables.insert(config::DATA_DIR, "/var/lib/identity".to_owned());
    variables.insert(config::LISTEN, "127.0.0.1:9000".to_owned());
    variables.insert(config::ACCESS_TOKEN_TTL, "0".to_owned());
    variables.insert(config::AUTHORIZATION_CODE_TTL, "30".to_owned());
    variables.insert(config::SESSION_TTL, "7200".to_owned());
    variables.insert(config::SESSION_IDLE_TTL, "3600".to_owned());
    variables.insert(config::TRUSTED_PROXIES, "10.0.0.0/8, fd00::/8".to_owned());
    variables.insert(config::ADDRESS_REQUEST_LIMIT, "0".to_owned());
    variables.insert(config::CLEANUP_INTERVAL, "30".to_owned());
    variables.insert(config::CLEANUP_BATCH_SIZE, "50".to_owned());

    let settings = read(&variables).unwrap();

    assert_eq!(settings.cleanup_interval, Duration::from_secs(30));
    assert_eq!(settings.cleanup_batch_size, 50);
    assert_eq!(settings.address_request_limit, 0);

    assert_eq!(settings.data_dir.to_str(), Some("/var/lib/identity"));
    assert_eq!(settings.listen.port(), 9000);
    assert_eq!(settings.access_token_ttl, Duration::ZERO);
    assert_eq!(settings.authorization_code_ttl, Duration::from_secs(30));
    assert_eq!(settings.session_ttl, Duration::from_hours(2));
    assert_eq!(settings.session_idle_ttl, Duration::from_hours(1));
    assert_eq!(settings.trusted_proxies.len(), 2);
}

/// Adds the variables of a bucket for backups.
fn with_bucket(variables: &mut HashMap<&'static str, String>) {
    let bucket = [
        (config::BACKUP_S3_ENDPOINT, "http://minio:9000"),
        (config::BACKUP_S3_BUCKET, "backups"),
        (config::BACKUP_S3_ACCESS_KEY, "access"),
        (config::BACKUP_S3_SECRET_KEY, "a bucket secret"),
    ];

    variables.extend(bucket.map(|(name, value)| (name, value.to_owned())));
}

#[test]
fn environment_reads_the_backups() {
    let mut variables = variables();

    with_bucket(&mut variables);
    variables.insert(config::BACKUP_SCHEDULE, "0 * * * *".to_owned());
    variables.insert(config::BACKUP_RETENTION, "3600".to_owned());
    variables.insert(config::BACKUP_S3_REGION, "eu-west-1".to_owned());
    variables.insert(config::RESTORE, "s3:backup_node_1_1.sqlite".to_owned());

    let settings = read(&variables).unwrap();
    let bucket = backup::Bucket::new("http://minio:9000", "backups")
        .with_region("eu-west-1")
        .with_key("access", "a bucket secret");
    let source = backup::Source::Object("backup_node_1_1.sqlite".to_owned());

    assert_eq!(settings.backup.schedule, "0 * * * *".parse().unwrap());
    assert_eq!(settings.backup.retention.0, Duration::from_hours(1));
    assert_eq!(settings.backup.bucket, Some(bucket));
    assert_eq!(settings.restore, Some(source));
}

#[test]
fn bucket_with_a_part_missing_names_it() {
    for name in [
        config::BACKUP_S3_BUCKET,
        config::BACKUP_S3_ACCESS_KEY,
        config::BACKUP_S3_SECRET_KEY,
    ] {
        let mut variables = variables();

        with_bucket(&mut variables);
        variables.remove(name);

        assert_eq!(read(&variables).unwrap_err().setting(), name);
    }
}

#[test]
fn bucket_whose_endpoint_is_no_address_is_rejected() {
    for endpoint in ["minio:9000", "ftp://minio", "a bucket"] {
        let mut variables = variables();

        with_bucket(&mut variables);
        variables.insert(config::BACKUP_S3_ENDPOINT, endpoint.to_owned());

        let error = read(&variables).unwrap_err();

        assert_eq!(error.setting(), config::BACKUP_S3_ENDPOINT, "{endpoint}");
    }
}

#[test]
fn environment_without_issuer_names_it() {
    let mut variables = variables();
    variables.remove(config::ISSUER);

    let error = read(&variables).unwrap_err();

    assert_eq!(
        error,
        config::MissingError {
            setting: config::ISSUER
        }
        .into()
    );
}

#[test]
fn environment_without_master_key_names_it() {
    let mut variables = variables();
    variables.remove(config::MASTER_KEY);

    let error = read(&variables).unwrap_err();

    assert_eq!(
        error,
        config::MissingError {
            setting: config::MASTER_KEY
        }
        .into()
    );
}

#[test]
fn environment_treats_an_empty_variable_as_missing() {
    let mut variables = variables();
    variables.insert(config::ISSUER, "  ".to_owned());

    let error = read(&variables).unwrap_err();

    assert!(matches!(error, config::Error::Missing(_)));
}

#[test]
fn environment_rejects_malformed_values() {
    let malformed = [
        (config::LISTEN, "not-an-address"),
        (config::ACCESS_TOKEN_TTL, "five"),
        (config::AUTHORIZATION_CODE_TTL, "-1"),
        (config::SESSION_TTL, "1h"),
        (config::SESSION_IDLE_TTL, "1.5"),
        (config::ADDRESS_REQUEST_LIMIT, "-1"),
        (config::ADDRESS_REQUEST_LIMIT, "10/s"),
        (config::CLEANUP_INTERVAL, "often"),
        (config::CLEANUP_INTERVAL, "0"),
        (config::CLEANUP_BATCH_SIZE, "0"),
        (config::CLEANUP_BATCH_SIZE, "-5"),
        (config::CLEANUP_BATCH_SIZE, "many"),
        (config::TRUSTED_PROXIES, "10.0.0.0/33"),
        (config::TRUSTED_PROXIES, "proxy.internal"),
        (config::CORS_ORIGINS, "admin.example.com"),
        (config::CORS_ORIGINS, "https://admin.example.com/"),
        (config::CORS_ORIGINS, "*"),
        (config::BACKUP_SCHEDULE, "daily"),
        (config::BACKUP_RETENTION, "a week"),
        (config::RESTORE, "/restore/a.sqlite"),
        (config::RESTORE, "s3:an-object-of-no-bucket"),
        (config::MASTER_KEY, "abc"),
        (config::MASTER_KEY, &"zz".repeat(32)),
    ];

    for (name, value) in malformed {
        let mut variables = variables();
        variables.insert(name, value.to_owned());

        let error = read(&variables).unwrap_err();

        assert!(matches!(error, config::Error::Invalid(_)), "{name}={value}");
        assert_eq!(error.setting(), name, "{name}={value}");
    }
}

#[test]
fn issuer_accepts_https_and_loopback_http() {
    let accepted = [
        "https://id.example.com",
        "https://id.example.com:8443",
        "https://id.example.com/",
        "http://localhost:8080",
        "http://app.localhost",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ];

    for issuer in accepted {
        let builder = config::Settings::builder("data", issuer);
        let settings = builder.master_key(config::MasterKey::new([7; 32])).build();

        assert!(settings.is_ok(), "{issuer}");
    }
}

#[test]
fn issuer_drops_its_trailing_slash() {
    let builder = config::Settings::builder("data", "https://id.example.com/");
    let settings = builder
        .master_key(config::MasterKey::new([7; 32]))
        .build()
        .unwrap();

    assert_eq!(settings.issuer, "https://id.example.com");
}

#[test]
fn issuer_rejects_http_on_a_public_host() {
    let mut variables = variables();
    variables.insert(config::ISSUER, "http://id.example.com".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.setting(), config::ISSUER);
    assert!(error.to_string().contains("https"));
}

#[test]
fn issuer_rejects_everything_but_an_origin() {
    let rejected = [
        "id.example.com",
        "ftp://id.example.com",
        "https://id.example.com/tenant",
        "https://id.example.com?x=1",
        "https://id.example.com#x",
        "https://user:password@id.example.com",
        "https://",
    ];

    for issuer in rejected {
        let builder = config::Settings::builder("data", issuer);
        let error = builder
            .master_key(config::MasterKey::new([7; 32]))
            .build()
            .unwrap_err();

        assert_eq!(error.setting(), config::ISSUER, "{issuer}");
    }
}

#[test]
fn session_idle_limit_longer_than_its_life_is_rejected() {
    let mut variables = variables();
    variables.insert(config::SESSION_TTL, "60".to_owned());
    variables.insert(config::SESSION_IDLE_TTL, "61".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.setting(), config::SESSION_IDLE_TTL);
}

#[test]
fn cluster_reads_its_nodes_and_secrets() {
    let settings = read(&cluster_variables()).unwrap();
    let cluster = settings.cluster.unwrap();

    assert_eq!(cluster.node_id, 2);
    assert_eq!(cluster.nodes.len(), 3);
    assert_eq!(
        cluster.nodes[2],
        config::Node::new(3, "10.0.0.3:8100", "10.0.0.3:8200")
    );
}

#[test]
fn cluster_takes_the_node_id_from_the_host_name_ordinal() {
    let mut variables = cluster_variables();
    variables.remove(config::NODE_ID);
    variables.insert(config::HOSTNAME, "identity-2".to_owned());

    let settings = read(&variables).unwrap();

    assert_eq!(settings.cluster.unwrap().node_id, 3);
}

#[test]
fn cluster_without_a_node_id_or_an_ordinal_names_the_node_id() {
    let mut variables = cluster_variables();
    variables.remove(config::NODE_ID);
    variables.insert(config::HOSTNAME, "laptop".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(
        error,
        config::MissingError {
            setting: config::NODE_ID
        }
        .into()
    );
}

#[test]
fn cluster_rejects_a_node_id_that_is_not_listed() {
    let mut variables = cluster_variables();
    variables.insert(config::NODE_ID, "4".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.setting(), config::NODE_ID);
}

#[test]
fn cluster_rejects_a_short_secret() {
    for name in [config::SECRET_RAFT, config::SECRET_STORE] {
        let mut variables = cluster_variables();
        variables.insert(name, "fifteen-chars-x".to_owned());

        let error = read(&variables).unwrap_err();

        assert_eq!(error.setting(), name);
    }
}

#[test]
fn cluster_rejects_one_secret_used_twice() {
    let mut variables = cluster_variables();
    variables.insert(config::SECRET_STORE, variables[config::SECRET_RAFT].clone());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.setting(), config::SECRET_STORE);
}

#[test]
fn cluster_without_a_secret_names_it() {
    let mut variables = cluster_variables();
    variables.remove(config::SECRET_RAFT);

    let error = read(&variables).unwrap_err();

    assert_eq!(
        error,
        config::MissingError {
            setting: config::SECRET_RAFT
        }
        .into()
    );
}

#[test]
fn cluster_rejects_malformed_node_lists() {
    let malformed = [
        "1 10.0.0.1:8100",
        "one 10.0.0.1:8100 10.0.0.1:8200",
        "1 10.0.0.1:8100 10.0.0.1:8200 extra",
        "2 10.0.0.2:8100 10.0.0.2:8200",
        "1 a:1 a:2; 2 b:1 b:2; 2 c:1 c:2",
        "0 a:1 a:2; 1 b:1 b:2; 2 c:1 c:2",
    ];

    for nodes in malformed {
        let mut variables = cluster_variables();
        variables.insert(config::NODES, nodes.to_owned());

        let error = read(&variables).unwrap_err();

        assert_eq!(error.setting(), config::NODES, "{nodes}");
    }
}

#[test]
fn settings_debug_output_hides_secrets() {
    let mut variables = cluster_variables();

    with_bucket(&mut variables);

    let settings = read(&variables).unwrap();
    let printed = format!("{settings:?}");

    assert!(!printed.contains("raft-secret"));
    assert!(!printed.contains("store-secret"));
    assert!(!printed.contains("abab"));
    assert!(!printed.contains("a bucket secret"));
}

#[test]
fn cluster_reads_its_drain_and_rejects_one_that_is_too_short() {
    let mut variables = cluster_variables();
    variables.insert(config::STORE_DRAIN, "5".to_owned());

    let settings = read(&variables).unwrap();

    assert_eq!(settings.cluster.unwrap().drain, Duration::from_secs(5));

    variables.insert(config::STORE_DRAIN, "2".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.setting(), config::STORE_DRAIN);
}

#[test]
fn environment_reads_the_first_administrator() {
    let mut variables = variables();

    variables.insert(config::BOOTSTRAP_EMAIL, " Ada@Example.com ".to_owned());

    let settings = read(&variables).unwrap();

    assert_eq!(settings.bootstrap_email.as_deref(), Some("ada@example.com"));
}

#[test]
fn environment_with_a_first_administrator_that_is_no_address_names_it() {
    let mut variables = variables();

    variables.insert(config::BOOTSTRAP_EMAIL, "not an address".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.setting(), config::BOOTSTRAP_EMAIL);
    assert_eq!(
        error.to_string(),
        "IDENTITY_BOOTSTRAP_EMAIL must be an email address"
    );
}

#[test]
fn cors_origins_are_a_list() {
    let mut variables = variables();
    let origins = "https://admin.example.com, http://localhost:5173";

    variables.insert(config::CORS_ORIGINS, origins.to_owned());

    let settings = read(&variables).unwrap();

    assert_eq!(
        settings.cors_origins,
        ["https://admin.example.com", "http://localhost:5173"]
    );
}

#[test]
fn environment_keeps_only_the_digest_of_the_first_client_secret() {
    let mut variables = variables();
    let secret = "a secret of more than 32 characters";

    assert!(read(&variables).unwrap().bootstrap_client_secret.is_none());

    variables.insert(config::BOOTSTRAP_CLIENT_SECRET, secret.to_owned());

    let settings = read(&variables).unwrap();
    let digest = settings.bootstrap_client_secret.unwrap();

    assert_eq!(
        digest.to_hex(),
        identity::secret::Digest::of(secret).to_hex()
    );
}

#[test]
fn environment_with_a_short_first_client_secret_names_it() {
    let mut variables = variables();

    variables.insert(config::BOOTSTRAP_CLIENT_SECRET, "too short".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(
        error.to_string(),
        "IDENTITY_BOOTSTRAP_CLIENT_SECRET must be at least 32 characters"
    );
}

#[test]
fn environment_turns_the_console_on() {
    let mut variables = variables();

    assert!(!read(&variables).unwrap().console);

    variables.insert(config::CONSOLE, "true".to_owned());

    assert!(read(&variables).unwrap().console);
}

#[test]
fn environment_serves_the_contract() {
    let mut variables = variables();

    assert!(!read(&variables).unwrap().openapi);

    variables.insert(config::OPENAPI, "true".to_owned());

    assert!(read(&variables).unwrap().openapi);
}

#[test]
fn environment_with_an_unclear_console_names_it() {
    let mut variables = variables();

    variables.insert(config::CONSOLE, "yes".to_owned());

    let error = read(&variables).unwrap_err();

    assert_eq!(error.to_string(), "IDENTITY_CONSOLE must be true or false");
}

#[test]
fn administrators_need_a_second_factor_unless_the_environment_says_no() {
    let mut variables = variables();

    assert!(read(&variables).unwrap().admin_second_factor);

    variables.insert(config::ADMIN_SECOND_FACTOR, "false".to_owned());

    assert!(!read(&variables).unwrap().admin_second_factor);
}

#[test]
fn schedule_takes_five_fields_and_nothing_else() {
    for good in ["30 2 * * *", "*/15 * * * *", "0 0 1,15 * Mon-Fri"] {
        assert!(good.parse::<backup::Schedule>().is_ok(), "{good}");
    }

    for bad in ["", "daily", "0 30 2 * * *", "30 2 * * \"", "30 2 * *"] {
        assert!(bad.parse::<backup::Schedule>().is_err(), "{bad}");
    }
}

#[test]
fn source_is_a_file_or_an_object() {
    let file = "file:/restore/a.sqlite".parse();
    let object = "s3:backup_node_1_1.sqlite".parse();

    assert_eq!(file, Ok(backup::Source::File("/restore/a.sqlite".into())));
    assert_eq!(
        object,
        Ok(backup::Source::Object("backup_node_1_1.sqlite".into()))
    );

    for bad in ["", "file:", "s3:", "/restore/a.sqlite", "http://a"] {
        assert!(bad.parse::<backup::Source>().is_err(), "{bad}");
    }
}

/// Returns the names of the settings in a text, once each.
fn settings_in(text: &str) -> std::collections::BTreeSet<&str> {
    text.split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|word| {
            word.strip_prefix("IDENTITY_")
                .is_some_and(|name| !name.is_empty())
        })
        .collect()
}

#[test]
fn every_setting_is_documented_and_every_documented_setting_exists() {
    let source = include_str!("../../src/config.rs");
    let guides = [
        include_str!("../../../../docs/configuration.md"),
        include_str!("../../../../docs/backup.md"),
    ];

    assert_eq!(settings_in(&guides.concat()), settings_in(source));
}

#[test]
fn settings_file_holds_every_kind_of_value() {
    let directory = common::TempDir::new();
    let logo = directory.path().join("logo.svg");

    std::fs::write(&logo, "<svg/>").unwrap();

    let text = format!(
        "issuer = 'https://id.example.com'\nmaster_key = '{}'\nsession_ttl = 90000\nconsole = true\n\
        trusted_proxies = ['10.0.0.0/8', 'fd00::/8']\nprimary_color = '#4F46E5'\nlogo = '{}'\n",
        "ab".repeat(32),
        logo.display()
    );
    let settings = read(&common::settings_file(&directory, &text)).unwrap();

    assert_eq!(settings.issuer, "https://id.example.com");
    assert_eq!(settings.session_ttl, Duration::from_hours(25));
    assert!(settings.console);
    assert_eq!(settings.trusted_proxies.len(), 2);
    assert_eq!(settings.primary_color.unwrap().as_str(), "#4f46e5");
    assert_eq!(settings.logo.unwrap().media_type(), "image/svg+xml");
}

#[test]
fn variable_wins_over_the_settings_file() {
    let directory = common::TempDir::new();
    let mut given = common::settings_file(&directory, "primary_color = '#000000'\nopenapi = true");

    given.extend(variables());
    given.insert(config::PRIMARY_COLOR, "#ffffff".to_owned());

    // An empty variable is not set, so it wins over nothing.
    given.insert(config::OPENAPI, String::new());

    let settings = read(&given).unwrap();

    assert_eq!(settings.primary_color.unwrap().as_str(), "#ffffff");
    assert!(settings.openapi);
}

#[test]
fn settings_file_that_cannot_be_used_says_why_and_shows_no_value() {
    let directory = common::TempDir::new();
    let cases = [
        ("primary_colour = '#000000'", "`primary_colour`"),
        ("Issuer = 'https://id.example.com'", "`Issuer`"),
        ("config = 'other.toml'", "`config`"),
        ("session_ttl = 1.5", "`session_ttl`"),
        ("console = true\nmaster_key = secret-value", "line 2"),
    ];

    for (text, words) in cases {
        let error = read(&common::settings_file(&directory, text)).unwrap_err();

        assert_eq!(error.setting(), config::CONFIG, "{text}");
        assert!(error.to_string().contains(words), "{error}");
        assert!(!error.to_string().contains("secret-value"), "{error}");
    }

    let missing = HashMap::from([(config::CONFIG, "/no/such/file.toml".to_owned())]);

    assert_eq!(read(&missing).unwrap_err().setting(), config::CONFIG);
}

#[test]
fn brand_that_cannot_be_used_stops_the_start() {
    for (name, value) in [
        (config::PRIMARY_COLOR, "red"),
        (config::LOGO, "/no/such.svg"),
    ] {
        let mut variables = variables();

        variables.insert(name, value.to_owned());

        assert_eq!(read(&variables).unwrap_err().setting(), name);
    }
}

#[test]
fn settings_file_knows_every_setting() {
    let mut known: std::collections::BTreeSet<&str> = config::NAMES.into();

    known.insert(config::CONFIG);

    assert_eq!(settings_in(include_str!("../../src/config.rs")), known);
}

#[test]
fn mail_server_needs_its_address_and_its_sender_together() {
    let mut variables = variables();

    assert!(read(&variables).unwrap().mail_server.is_none());

    variables.insert(config::SMTP_URL, "smtps://mail.example.com".to_owned());

    let error = read(&variables).unwrap_err().to_string();

    assert!(error.contains(config::EMAIL_FROM), "{error}");

    variables.insert(config::EMAIL_FROM, "Example <id@example.com>".to_owned());

    assert!(read(&variables).unwrap().mail_server.is_some());

    variables.insert(config::SMTP_USERNAME, "identity".to_owned());

    let error = read(&variables).unwrap_err().to_string();

    assert!(error.contains(config::SMTP_PASSWORD), "{error}");
}

#[test]
fn mail_server_rejects_what_it_cannot_use() {
    for (url, from, setting) in [
        ("mail.example.com", "id@example.com", config::SMTP_URL),
        (
            "https://mail.example.com",
            "id@example.com",
            config::SMTP_URL,
        ),
        (
            "smtp://a:b@mail.example.com",
            "id@example.com",
            config::SMTP_URL,
        ),
        (
            "smtps://mail.example.com?tls=none",
            "id@example.com",
            config::SMTP_URL,
        ),
        ("smtps://mail.example.com", "nobody", config::EMAIL_FROM),
    ] {
        let mut variables = variables();

        variables.insert(config::SMTP_URL, url.to_owned());
        variables.insert(config::EMAIL_FROM, from.to_owned());

        let error = read(&variables).unwrap_err().to_string();

        assert!(error.contains(setting), "{url} {from}: {error}");
    }
}

#[test]
fn environment_reads_another_master_key() {
    let mut variables = variables();

    assert!(!read(&variables).unwrap().master_key.has_other());

    variables.insert(config::OTHER_MASTER_KEY, "cd".repeat(32));

    assert!(read(&variables).unwrap().master_key.has_other());
}

#[test]
fn environment_rejects_another_master_key_that_is_no_other_key() {
    for value in ["ab".repeat(32), "short".to_owned()] {
        let mut variables = variables();

        variables.insert(config::OTHER_MASTER_KEY, value);

        let error = read(&variables).unwrap_err();

        assert_eq!(error.setting(), config::OTHER_MASTER_KEY);
        assert!(!error.to_string().contains("ab"));
    }
}

#[test]
fn sign_up_reads_who_can_and_needs_a_mail_server_to_open() {
    let mut variables = variables();

    variables.insert(config::SIGN_UP, "closed".to_owned());

    assert!(read(&variables).unwrap().sign_up.is_some());

    variables.insert(config::SIGN_UP, "example.com, Example.org".to_owned());

    let error = read(&variables).unwrap_err().to_string();

    assert!(error.contains(config::SMTP_URL), "{error}");

    variables.insert(config::SMTP_URL, "smtps://mail.example.com".to_owned());
    variables.insert(config::EMAIL_FROM, "id@example.com".to_owned());

    let policy = read(&variables).unwrap().sign_up.unwrap();

    assert_eq!(policy.listed(), ["example.com", "example.org"]);
}

#[test]
fn sign_up_rejects_what_is_no_domain() {
    for text in [
        "everyone",
        "@example.com",
        "example..com",
        "example.com/x",
        ",",
    ] {
        let mut variables = variables();

        variables.insert(config::SIGN_UP, text.to_owned());

        let error = read(&variables).unwrap_err().to_string();

        assert!(error.contains(config::SIGN_UP), "{text}: {error}");
    }
}

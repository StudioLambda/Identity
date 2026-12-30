//! An authenticator in software: it makes passkeys and signs challenges with them, the way a
//! browser and a phone do together, and answers with the JSON that a browser sends.

use p256::ecdsa::signature::Signer;
use serde_json::Value;
use serde_json::json;
use sha2::Digest;

use super::unique;

/// Written in every flags byte: the person was there and was checked.
const PRESENT_AND_VERIFIED: u8 = 0b0000_0101;

/// The key can be copied to other devices, and is.
const BACKED_UP: u8 = 0b0001_1000;

/// A public key follows in the authenticator data.
const HAS_KEY: u8 = 0b0100_0000;

/// One passkey on a device.
pub struct Authenticator {
    /// The private key.
    key: p256::ecdsa::SigningKey,

    /// What the device calls the passkey.
    pub credential_id: Vec<u8>,

    /// The user the passkey names, in base64url, as the registration gave it.
    user_handle: String,

    /// The host the passkey belongs to.
    host: String,

    /// Where the browser is.
    pub origin: String,

    /// How many times the key has signed. Always zero for a synchronized passkey.
    pub counter: u32,

    /// Whether the passkey is synchronized.
    is_synced: bool,

    /// Whether the device checks the person before it signs.
    pub verifies_the_person: bool,
}

/// Encodes bytes as WebAuthn JSON does.
fn encode(bytes: &[u8]) -> String {
    identity::secret::encode(bytes)
}

/// Writes a CBOR byte string of fewer than 65536 bytes.
fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();

    [&[0x59], &length.to_be_bytes()[..], bytes].concat()
}

impl Authenticator {
    /// Answers the options of a registration with a new key that stays on the device.
    pub fn register(options: &Value) -> (Self, Value) {
        Self::register_with(options, false)
    }

    /// Answers the options of a registration. A synchronized passkey counts no use.
    pub fn register_with(options: &Value, is_synced: bool) -> (Self, Value) {
        let digest: [u8; 32] = sha2::Sha256::digest(unique().as_bytes()).into();
        let device = Self {
            key: p256::ecdsa::SigningKey::from_slice(&digest).unwrap(),
            credential_id: sha2::Sha256::digest(digest).to_vec(),
            user_handle: options["user"]["id"].as_str().unwrap().to_owned(),
            host: options["rp"]["id"].as_str().unwrap().to_owned(),
            origin: "http://localhost:8080".to_owned(),
            counter: 0,
            is_synced,
            verifies_the_person: true,
        };
        let answer = device.registration(options);

        (device, answer)
    }

    /// Answers the options of a registration with the key the device has.
    pub fn registration(&self, options: &Value) -> Value {
        let point = self.key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let id_length = u16::try_from(self.credential_id.len()).unwrap();

        // A COSE key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}.
        let cose = [
            &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
            &bytes[1..33],
            &[0x22, 0x58, 0x20],
            &bytes[33..65],
        ]
        .concat();
        let data = [
            &self.data(HAS_KEY)[..],
            &[0; 16],
            &id_length.to_be_bytes(),
            &self.credential_id,
            &cose,
        ]
        .concat();

        // {"fmt": "none", "attStmt": {}, "authData": data}
        let attestation = [
            &[0xa3, 0x63][..],
            b"fmt",
            &[0x64],
            b"none",
            &[0x67],
            b"attStmt",
            &[0xa0, 0x68],
            b"authData",
            &cbor_bytes(&data),
        ]
        .concat();
        let client_data = self.client_data("webauthn.create", options);

        json!({
            "id": encode(&self.credential_id),
            "rawId": encode(&self.credential_id),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": { "credProps": { "rk": true } },
            "response": {
                "attestationObject": encode(&attestation),
                "clientDataJSON": encode(&client_data),
                "transports": ["internal"],
            },
        })
    }

    /// Signs the challenge of a login.
    pub fn sign(&mut self, options: &Value) -> Value {
        if !self.is_synced {
            self.counter += 1;
        }

        let data = self.data(0);
        let client_data = self.client_data("webauthn.get", options);
        let signed = [&data[..], &sha2::Sha256::digest(&client_data)].concat();
        let signature: p256::ecdsa::Signature = self.key.sign(&signed);

        json!({
            "id": encode(&self.credential_id),
            "rawId": encode(&self.credential_id),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "authenticatorData": encode(&data),
                "clientDataJSON": encode(&client_data),
                "signature": encode(signature.to_der().as_bytes()),
                "userHandle": self.user_handle,
            },
        })
    }

    /// Writes the authenticator data that every answer has: host, flags and counter.
    fn data(&self, more_flags: u8) -> Vec<u8> {
        let checked = if self.verifies_the_person {
            PRESENT_AND_VERIFIED
        } else {
            0b0000_0001
        };
        let synced = if self.is_synced { BACKED_UP } else { 0 };
        let flags = checked | synced | more_flags;

        [
            &sha2::Sha256::digest(self.host.as_bytes())[..],
            &[flags],
            &self.counter.to_be_bytes(),
        ]
        .concat()
    }

    /// Writes what the browser says about the request.
    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        let data = json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": false,
        });

        data.to_string().into_bytes()
    }
}

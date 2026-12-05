//! DSSE v1 envelopes protected by explicitly trusted Ed25519 public keys.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Error, Result, canonical, identifier};

/// Highest decoded payload size supported by the standalone signing protocol.
pub const MAX_PAYLOAD_BYTES: usize = 524_288;
const MAX_BASE64_PAYLOAD_BYTES: usize = MAX_PAYLOAD_BYTES.div_ceil(3).saturating_mul(4);

/// Configured key IDs and their standard Base64-encoded raw public keys.
pub type TrustKeys = BTreeMap<String, String>;

/// Local signing credentials. The serialized form contains private key material.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    id: String,
    private_key: String,
    public_key: String,
}

impl Signer {
    /// Create an Ed25519 key pair from the OS random generator.
    pub fn generate(id: &str) -> Result<Self> {
        check_key_id(id)?;
        let mut seed = [0_u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|error| Error::new("RANDOM_UNAVAILABLE", error.to_string()))?;
        let key = SigningKey::from_bytes(&seed);
        Ok(Self {
            id: id.to_owned(),
            private_key: STANDARD.encode(key.to_bytes()),
            public_key: STANDARD.encode(key.verifying_key().to_bytes()),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn public_key(&self) -> &str {
        &self.public_key
    }

    fn signing_key(&self) -> Result<SigningKey> {
        check_key_id(&self.id)?;
        let seed = decode_fixed(&self.private_key, "INVALID_PRIVATE_KEY")?;
        let public_key: [u8; 32] = decode_fixed(&self.public_key, "INVALID_PUBLIC_KEY")?;
        let key = SigningKey::from_bytes(&seed);
        if key.verifying_key().to_bytes() != public_key {
            return Err(Error::new(
                "KEY_MISMATCH",
                "signer's public and private keys differ",
            ));
        }
        Ok(key)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

impl Envelope {
    /// Match the single signature's key ID after verifying the envelope.
    pub fn signed_by(&self, id: &str) -> bool {
        matches!(self.signatures.as_slice(), [signature] if signature.keyid == id)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeSignature {
    pub keyid: String,
    pub sig: String,
}

/// Sign the canonical bytes of an evidence, permit, receipt or gate action payload.
pub fn sign(signer: &Signer, kind: &str, payload: &Value) -> Result<Envelope> {
    let payload_type = expected_type(kind)?;
    let payload = canonical::encode(payload)?;
    check_payload_size(payload.len())?;
    let key = signer.signing_key()?;
    let signature = key.sign(&pae(payload_type, &payload));
    Ok(Envelope {
        payload_type: payload_type.to_owned(),
        payload: STANDARD.encode(payload),
        signatures: vec![EnvelopeSignature {
            keyid: signer.id().to_owned(),
            sig: STANDARD.encode(signature.to_bytes()),
        }],
    })
}

/// Authenticate an envelope under a configured key and return its canonical value.
pub fn verify(envelope: &Envelope, kind: &str, trust: &TrustKeys) -> Result<Value> {
    let payload_type = expected_type(kind)?;
    if envelope.payload_type != payload_type {
        return Err(Error::new("ENVELOPE_TYPE", "unexpected DSSE payload type"));
    }
    let [signature] = envelope.signatures.as_slice() else {
        return Err(Error::new(
            "INVALID_ENVELOPE",
            "an envelope must contain one signature",
        ));
    };
    check_key_id(&signature.keyid)?;
    let public_key = trust
        .get(&signature.keyid)
        .ok_or_else(|| Error::new("UNTRUSTED_KEY", "envelope signer has no configured key"))?;
    let public_key = VerifyingKey::from_bytes(&decode_fixed(public_key, "INVALID_PUBLIC_KEY")?)
        .map_err(|_| Error::new("INVALID_PUBLIC_KEY", "invalid Ed25519 public key"))?;
    let signature = Signature::from_bytes(&decode_fixed(&signature.sig, "INVALID_SIGNATURE")?);
    if envelope.payload.len() > MAX_BASE64_PAYLOAD_BYTES {
        return Err(Error::new(
            "JSON_SIZE",
            "DSSE payload exceeds the byte limit",
        ));
    }
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| Error::new("INVALID_ENVELOPE", "invalid Base64 payload"))?;
    check_payload_size(payload.len())?;
    if STANDARD.encode(&payload) != envelope.payload {
        return Err(Error::new(
            "INVALID_ENVELOPE",
            "non-canonical Base64 payload",
        ));
    }
    public_key
        .verify_strict(&pae(payload_type, &payload), &signature)
        .map_err(|_| Error::new("INVALID_SIGNATURE", "DSSE signature verification failed"))?;
    let value = canonical::parse(&payload)?;
    if canonical::encode(&value)? != payload {
        return Err(Error::new(
            "NON_CANONICAL_PAYLOAD",
            "signed payload is not canonical JSON",
        ));
    }
    Ok(value)
}

fn check_key_id(id: &str) -> Result<()> {
    if !identifier(id) {
        return Err(Error::new("INVALID_KEY_ID", "invalid DSSE signing key ID"));
    }
    Ok(())
}

fn check_payload_size(length: usize) -> Result<()> {
    if length > MAX_PAYLOAD_BYTES {
        return Err(Error::new(
            "JSON_SIZE",
            "DSSE payload exceeds the byte limit",
        ));
    }
    Ok(())
}

fn expected_type(kind: &str) -> Result<&'static str> {
    match kind {
        "evidence" => Ok("application/vnd.agentropy.evidence.v1+json"),
        "permit" => Ok("application/vnd.agentropy.permit.v1+json"),
        "receipt" => Ok("application/vnd.agentropy.receipt.v1+json"),
        "action" => Ok("application/vnd.agentropy.action.v1+json"),
        "gate-approval" => Ok("application/vnd.agentropy.gate-approval.v1+json"),
        _ => Err(Error::new("ENVELOPE_TYPE", "unsupported DSSE payload kind")),
    }
}

fn decode_fixed<const N: usize>(encoded: &str, code: &'static str) -> Result<[u8; N]> {
    if encoded.len() != N.div_ceil(3).saturating_mul(4) {
        return Err(Error::new(
            code,
            "encoded Ed25519 value has an invalid length",
        ));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| Error::new(code, "invalid Base64 Ed25519 value"))?;
    if STANDARD.encode(&bytes) != encoded {
        return Err(Error::new(code, "non-canonical Base64 Ed25519 value"));
    }
    bytes
        .try_into()
        .map_err(|_| Error::new(code, "decoded Ed25519 value has an invalid length"))
}

fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

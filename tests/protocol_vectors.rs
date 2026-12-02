use agentropy::{ClauseResult, ClauseStatus, Decision, Verdict, canonical, signing};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct CanonicalCase {
    id: String,
    domain: String,
    input_utf8: String,
    canonical_hex: Option<String>,
    sha256: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct DsseCase {
    id: String,
    public_key_base64: String,
    envelope: signing::Envelope,
    valid: bool,
}

#[derive(Deserialize)]
struct DecisionCase {
    id: String,
    clauses: Vec<ClauseStatus>,
    expected: Verdict,
}

#[derive(Deserialize)]
struct Vectors {
    canonical: Vec<CanonicalCase>,
    decision: Vec<DecisionCase>,
    dsse: Vec<DsseCase>,
}

fn vectors() -> Result<Vectors, serde_json::Error> {
    serde_json::from_str(include_str!("../vectors/protocol.json"))
}

#[test]
fn canonical_and_digest_match_standalone_vectors() -> Result<(), Box<dyn std::error::Error>> {
    for case in vectors()?.canonical {
        let parsed = canonical::parse(case.input_utf8.as_bytes());
        if let Some(expected) = case.error {
            let code = parsed.as_ref().err().map(|error| error.code);
            assert_eq!(code, Some(expected.as_str()), "{}", case.id);
        } else {
            let parsed = parsed?;
            assert_eq!(
                Some(hex::encode(canonical::encode(&parsed)?)),
                case.canonical_hex,
                "{}",
                case.id
            );
            assert_eq!(
                Some(canonical::digest(&case.domain, &parsed)?),
                case.sha256,
                "{}",
                case.id
            );
        }
    }
    Ok(())
}

#[test]
fn ed25519_verifies_standalone_dsse_vectors() -> Result<(), Box<dyn std::error::Error>> {
    for case in vectors()?.dsse {
        let kind = match case.envelope.payload_type.as_str() {
            "application/vnd.agentropy.permit.v1+json" => "permit",
            "application/vnd.agentropy.receipt.v1+json" => "receipt",
            _ => "evidence",
        };
        let mut trust = signing::TrustKeys::new();
        trust.insert("issuer-test-1".to_owned(), case.public_key_base64);
        assert_eq!(
            signing::verify(&case.envelope, kind, &trust).is_ok(),
            case.valid,
            "{}",
            case.id
        );
    }
    Ok(())
}

#[test]
fn decision_matches_the_complete_bounded_truth_table() -> Result<(), serde_json::Error> {
    for case in vectors()?.decision {
        let clauses = case
            .clauses
            .into_iter()
            .enumerate()
            .map(|(index, status)| ClauseResult {
                id: format!("clause-{index}"),
                status,
                reason: None,
            })
            .collect();
        assert_eq!(
            Decision::from_clauses(clauses).verdict,
            case.expected,
            "{}",
            case.id
        );
    }
    Ok(())
}

#[test]
fn newly_signed_envelope_requires_the_configured_issuer_and_type() -> agentropy::Result<()> {
    let signer = signing::Signer::generate("payables-review")?;
    let payload = json!({"invoice": "A-1", "amount_minor": 12500});
    let envelope = signing::sign(&signer, "evidence", &payload)?;

    let mut trust = signing::TrustKeys::new();
    assert_eq!(
        signing::verify(&envelope, "evidence", &trust)
            .err()
            .map(|error| error.code),
        Some("UNTRUSTED_KEY")
    );
    trust.insert(signer.id().to_owned(), signer.public_key().to_owned());
    assert_eq!(signing::verify(&envelope, "evidence", &trust)?, payload);
    assert_eq!(
        signing::verify(&envelope, "permit", &trust)
            .err()
            .map(|error| error.code),
        Some("ENVELOPE_TYPE")
    );
    let mut repeated_signature = envelope.clone();
    repeated_signature.signatures.extend(envelope.signatures);
    assert_eq!(
        signing::verify(&repeated_signature, "evidence", &trust)
            .err()
            .map(|error| error.code),
        Some("INVALID_ENVELOPE")
    );
    Ok(())
}

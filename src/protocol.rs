use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::canonical::{digest, normalize};
use crate::signing::{Envelope, Signer, TrustKeys, sign, verify};
use crate::{
    ClauseResult, ClauseStatus, Clock, Decision, Error, Result, SystemClock, Verdict, identifier,
    policy,
};

const MAX_TTL: u64 = 86_400;
const MAX_CLAUSES: usize = 128;
const MAX_EVIDENCE: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRequirement {
    name: String,
    issuer: String,
    max_age_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    id: String,
    version: u8,
    evidence: Vec<EvidenceRequirement>,
    preconditions: Vec<Value>,
    postconditions: Vec<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceBody {
    name: String,
    issued_at: i64,
    action_digest: String,
    snapshot_digest: String,
    claims: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PermitBody {
    pub id: String,
    pub audience: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub action_digest: String,
    pub snapshot_digest: String,
    pub evidence_digest: String,
    pub decision_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptBody {
    permit_id: String,
    permit_digest: String,
    outcome: Value,
}

#[derive(Serialize)]
pub struct Authorization {
    pub decision: Decision,
    pub permit: Option<Envelope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub permit_keys: TrustKeys,
    pub receipt_keys: TrustKeys,
    #[serde(default)]
    pub evidence_keys: TrustKeys,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequest {
    pub action: Value,
    pub snapshot: Value,
    #[serde(default)]
    pub evidence: Vec<Envelope>,
    pub permit: Envelope,
    pub receipt: Option<Envelope>,
    pub trust: Trust,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutcomeVerdict {
    Verified,
    Violated,
    Unresolved,
}

#[derive(Serialize)]
pub struct Verification {
    pub verdict: OutcomeVerdict,
    pub reason: &'static str,
    pub clauses: Vec<ClauseResult>,
}

pub(crate) struct Issuer<'a> {
    pub authority: &'a Signer,
    pub audience: &'a str,
    pub evidence_keys: &'a TrustKeys,
}

fn decode<T: DeserializeOwned>(value: Value, code: &'static str) -> Result<T> {
    serde_json::from_value(value).map_err(|error| Error::new(code, error.to_string()))
}

pub(crate) fn json_value<T: Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|error| Error::new("SERIALIZATION", error.to_string()))
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn validate_action(action: &Value) -> Result<()> {
    let valid = action.as_object().is_some_and(|fields| fields.len() == 3)
        && action
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(identifier)
        && action
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(identifier)
        && action.get("params").is_some_and(Value::is_object);
    if !valid {
        return Err(Error::new("INVALID_ACTION", "expected id, kind and params"));
    }
    Ok(())
}

fn valid_path(path: &Value) -> bool {
    path.as_array().is_some_and(|parts| {
        parts.len() <= 32
            && parts
                .iter()
                .all(|part| part.is_string() || part.as_u64().is_some())
    })
}

fn valid_operand(operand: &Value, postcondition: bool) -> bool {
    let Some(fields) = operand.as_object() else {
        return false;
    };
    if fields.len() == 1 && fields.contains_key("literal") {
        return true;
    }
    let source = fields.get("source").and_then(Value::as_str);
    fields.len() == 2
        && (matches!(source, Some("action" | "state" | "evidence"))
            || (postcondition && source == Some("outcome")))
        && fields.get("path").is_some_and(valid_path)
}

fn validate_clauses(clauses: &[Value], postcondition: bool) -> bool {
    if clauses.len() > MAX_CLAUSES {
        return false;
    }
    let mut ids = BTreeSet::new();
    clauses.iter().all(|clause| {
        let Some(fields) = clause.as_object() else {
            return false;
        };
        let Some(id) = clause
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| identifier(id))
        else {
            return false;
        };
        let operand = |name: &str| {
            fields
                .get(name)
                .is_some_and(|item| valid_operand(item, postcondition))
        };
        let list = |name: &str| {
            fields
                .get(name)
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    !items.is_empty()
                        && items.len() <= MAX_CLAUSES
                        && items.iter().all(|item| valid_operand(item, postcondition))
                })
        };
        let only = |allowed: &[&str]| {
            fields
                .keys()
                .all(|key| matches!(key.as_str(), "id" | "op") || allowed.contains(&key.as_str()))
        };
        let bounds = || {
            (fields.contains_key("minimum") || fields.contains_key("maximum"))
                && ["minimum", "maximum"]
                    .iter()
                    .all(|name| !fields.contains_key(*name) || operand(name))
        };
        ids.insert(id)
            && match fields.get("op").and_then(Value::as_str) {
                Some("equal" | "subset") => {
                    only(&["left", "right"]) && operand("left") && operand("right")
                }
                Some("bounds") => {
                    only(&["value", "minimum", "maximum"]) && operand("value") && bounds()
                }
                Some("conservation") => {
                    only(&["inputs", "outputs"]) && list("inputs") && list("outputs")
                }
                Some("aggregate") => {
                    only(&["values", "function", "item_path", "minimum", "maximum"])
                        && operand("values")
                        && bounds()
                        && matches!(
                            fields.get("function").and_then(Value::as_str),
                            Some("sum" | "count" | "min" | "max")
                        )
                        && fields.get("item_path").is_none_or(valid_path)
                }
                _ => false,
            }
    })
}

fn contract(snapshot: &Value) -> Result<Contract> {
    let fields = snapshot
        .as_object()
        .filter(|fields| fields.len() == 2 && fields.get("state").is_some_and(Value::is_object))
        .ok_or_else(|| Error::new("INVALID_SNAPSHOT", "expected state and contract"))?;
    let payload = fields
        .get("contract")
        .ok_or_else(|| Error::new("INVALID_SNAPSHOT", "contract is missing"))?;
    let contract: Contract = decode(payload.clone(), "INVALID_CONTRACT")?;
    let mut names = BTreeSet::new();
    if contract.version != 1
        || !identifier(&contract.id)
        || contract.evidence.len() > MAX_EVIDENCE
        || !contract.evidence.iter().all(|req| {
            identifier(&req.name)
                && identifier(&req.issuer)
                && req.max_age_seconds >= 0
                && names.insert(&req.name)
        })
        || !validate_clauses(&contract.preconditions, false)
        || !validate_clauses(&contract.postconditions, true)
    {
        return Err(Error::new(
            "INVALID_CONTRACT",
            "contract does not match protocol v1",
        ));
    }
    Ok(contract)
}

pub fn issue_evidence(
    signer: &Signer,
    action: &Value,
    snapshot: &Value,
    name: &str,
    claims: &Value,
) -> Result<Envelope> {
    validate_action(action)?;
    contract(snapshot)?;
    if !identifier(name) || !claims.is_object() {
        return Err(Error::new(
            "INVALID_EVIDENCE",
            "expected an evidence name and an object of claims",
        ));
    }
    let body = EvidenceBody {
        name: name.to_owned(),
        issued_at: SystemClock.now()?,
        action_digest: digest("action", action)?,
        snapshot_digest: digest("snapshot", snapshot)?,
        claims: claims.clone(),
    };
    sign(signer, "evidence", &json_value(&body)?)
}

fn result(id: impl Into<String>, status: ClauseStatus, reason: &'static str) -> ClauseResult {
    ClauseResult {
        id: id.into(),
        status,
        reason: Some(reason.to_owned()),
    }
}

struct Evaluated {
    decision: Decision,
    evidence_digest: String,
    sources: Value,
}

fn preconditions(
    action: &Value,
    snapshot: &Value,
    contract: &Contract,
    envelopes: &[Envelope],
    keys: &TrustKeys,
    now: i64,
) -> Result<Evaluated> {
    if envelopes.len() > MAX_EVIDENCE {
        return Err(Error::new(
            "INVALID_EVIDENCE",
            "too many evidence envelopes",
        ));
    }
    let action_hash = digest("action", action)?;
    let snapshot_hash = digest("snapshot", snapshot)?;
    let mut facts = Map::new();
    let mut ordered = BTreeMap::new();
    let mut clauses = Vec::new();
    let requirements: BTreeMap<&str, &EvidenceRequirement> = contract
        .evidence
        .iter()
        .map(|requirement| (requirement.name.as_str(), requirement))
        .collect();

    for envelope in envelopes {
        let body: EvidenceBody = match verify(envelope, "evidence", keys)
            .and_then(|value| decode(value, "INVALID_EVIDENCE"))
        {
            Ok(body) => body,
            Err(error) => {
                clauses.push(result("evidence", ClauseStatus::Violated, error.code));
                continue;
            }
        };
        let requirement = requirements.get(body.name.as_str());
        let id = format!("evidence:{}", body.name);
        let Some(requirement) = requirement else {
            clauses.push(result(id, ClauseStatus::Violated, "UNEXPECTED_EVIDENCE"));
            continue;
        };
        if ordered.insert(body.name.clone(), envelope).is_some() {
            clauses.push(result(id, ClauseStatus::Violated, "DUPLICATE_EVIDENCE"));
            continue;
        }
        if !envelope.signed_by(&requirement.issuer)
            || body.action_digest != action_hash
            || body.snapshot_digest != snapshot_hash
            || !body.claims.is_object()
            || body.issued_at < 0
        {
            clauses.push(result(id, ClauseStatus::Violated, "EVIDENCE_BINDING"));
        } else if body.issued_at > now
            || now
                .checked_sub(body.issued_at)
                .is_none_or(|age| age > requirement.max_age_seconds)
        {
            clauses.push(result(id, ClauseStatus::Unresolved, "STALE_EVIDENCE"));
        } else {
            facts.insert(
                body.name,
                json!({"issued_at": body.issued_at, "claims": body.claims}),
            );
            clauses.push(result(id, ClauseStatus::Satisfied, "VERIFIED_EVIDENCE"));
        }
    }
    for name in requirements
        .keys()
        .filter(|name| !ordered.contains_key(**name))
    {
        clauses.push(result(
            format!("evidence:{name}"),
            ClauseStatus::Unresolved,
            "MISSING_EVIDENCE",
        ));
    }
    clauses.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.reason.cmp(&b.reason)));
    let sources = json!({"action": action, "state": snapshot.get("state"), "evidence": facts});
    if contract.preconditions.is_empty() {
        clauses.push(result(
            "policy:preconditions",
            ClauseStatus::Unresolved,
            "EMPTY_PRECONDITIONS",
        ));
    } else {
        clauses.extend(policy::evaluate(&contract.preconditions, &sources)?);
    }
    let evidence_digest = digest(
        "evidence",
        &json_value(&ordered.values().collect::<Vec<_>>())?,
    )?;
    Ok(Evaluated {
        decision: Decision::from_clauses(clauses),
        evidence_digest,
        sources,
    })
}

pub(crate) fn authorize_at(
    issuer: Issuer<'_>,
    action: &Value,
    snapshot: &Value,
    evidence: &[Envelope],
    ttl_seconds: u64,
    now: i64,
) -> Result<Authorization> {
    let action = normalize(action)?;
    let snapshot = normalize(snapshot)?;
    validate_action(&action)?;
    let contract = contract(&snapshot)?;
    if !identifier(issuer.audience) || !(1..=MAX_TTL).contains(&ttl_seconds) || now < 0 {
        return Err(Error::new(
            "INVALID_PERMIT_PARAMETERS",
            "invalid audience, clock or permit lifetime",
        ));
    }
    let checked = preconditions(
        &action,
        &snapshot,
        &contract,
        evidence,
        issuer.evidence_keys,
        now,
    )?;
    let decision = checked.decision;
    if decision.verdict != Verdict::Allow {
        return Ok(Authorization {
            decision,
            permit: None,
        });
    }
    let ttl = i64::try_from(ttl_seconds)
        .map_err(|_| Error::new("INVALID_PERMIT_PARAMETERS", "invalid lifetime"))?;
    let expires_at = now
        .checked_add(ttl)
        .ok_or_else(|| Error::new("INVALID_PERMIT_PARAMETERS", "invalid expiry"))?;
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Error::new("RANDOMNESS", "OS randomness unavailable"))?;
    let body = PermitBody {
        id: hex::encode(id),
        audience: issuer.audience.to_owned(),
        issued_at: now,
        expires_at,
        action_digest: digest("action", &action)?,
        snapshot_digest: digest("snapshot", &snapshot)?,
        evidence_digest: checked.evidence_digest,
        decision_digest: digest("decision", &json_value(&decision)?)?,
    };
    let permit = sign(issuer.authority, "permit", &json_value(&body)?)?;
    Ok(Authorization {
        decision,
        permit: Some(permit),
    })
}

fn decode_permit(permit: &Envelope, keys: &TrustKeys) -> Result<PermitBody> {
    let body: PermitBody = decode(verify(permit, "permit", keys)?, "INVALID_PERMIT")?;
    let ttl = body
        .expires_at
        .checked_sub(body.issued_at)
        .and_then(|ttl| u64::try_from(ttl).ok());
    if !identifier(&body.id)
        || !identifier(&body.audience)
        || body.issued_at < 0
        || ttl.is_none_or(|ttl| !(1..=MAX_TTL).contains(&ttl))
        || [
            &body.action_digest,
            &body.snapshot_digest,
            &body.evidence_digest,
            &body.decision_digest,
        ]
        .iter()
        .any(|value| !is_digest(value))
    {
        return Err(Error::new("INVALID_PERMIT", "malformed permit claims"));
    }
    Ok(body)
}

pub(crate) fn check_permit(
    permit: &Envelope,
    keys: &TrustKeys,
    audience: &str,
) -> Result<PermitBody> {
    let body = decode_permit(permit, keys)?;
    if body.audience != audience {
        return Err(Error::new(
            "PERMIT_AUDIENCE",
            "permit audience does not match executor",
        ));
    }
    Ok(body)
}

fn report(verdict: OutcomeVerdict, reason: &'static str) -> Verification {
    Verification {
        verdict,
        reason,
        clauses: Vec::new(),
    }
}

fn verification_error(error: Error) -> Verification {
    if error.code == "UNTRUSTED_KEY" {
        report(OutcomeVerdict::Unresolved, error.code)
    } else {
        report(OutcomeVerdict::Violated, error.code)
    }
}

pub fn verify_receipt(request: &VerificationRequest) -> Result<Verification> {
    let action = normalize(&request.action)?;
    let snapshot = normalize(&request.snapshot)?;
    validate_action(&action)?;
    let contract = contract(&snapshot)?;
    let body = match decode_permit(&request.permit, &request.trust.permit_keys) {
        Ok(body) => body,
        Err(error) => return Ok(verification_error(error)),
    };
    if body.action_digest != digest("action", &action)?
        || body.snapshot_digest != digest("snapshot", &snapshot)?
    {
        return Ok(report(OutcomeVerdict::Violated, "PERMIT_BINDING"));
    }
    let evaluation = preconditions(
        &action,
        &snapshot,
        &contract,
        &request.evidence,
        &request.trust.evidence_keys,
        body.issued_at,
    )?;
    if evaluation.decision.clauses.iter().any(|clause| {
        clause.status == ClauseStatus::Violated && clause.reason.as_deref() != Some("UNTRUSTED_KEY")
    }) {
        return Ok(report(OutcomeVerdict::Violated, "DECISION_BINDING"));
    }
    if evaluation.decision.clauses.iter().any(|clause| {
        matches!(
            clause.reason.as_deref(),
            Some("MISSING_EVIDENCE" | "UNTRUSTED_KEY")
        )
    }) {
        return Ok(report(OutcomeVerdict::Unresolved, "EVIDENCE_UNAVAILABLE"));
    }
    if evaluation.decision.verdict != Verdict::Allow
        || body.evidence_digest != evaluation.evidence_digest
        || body.decision_digest != digest("decision", &json_value(&evaluation.decision)?)?
    {
        return Ok(report(OutcomeVerdict::Violated, "DECISION_BINDING"));
    }
    let Some(receipt) = &request.receipt else {
        return Ok(report(OutcomeVerdict::Unresolved, "MISSING_RECEIPT"));
    };
    let receipt: ReceiptBody = match verify(receipt, "receipt", &request.trust.receipt_keys)
        .and_then(|value| decode(value, "INVALID_RECEIPT"))
    {
        Ok(receipt) => receipt,
        Err(error) => return Ok(verification_error(error)),
    };
    if receipt.permit_id != body.id
        || receipt.permit_digest != digest("permit", &json_value(&request.permit)?)?
        || !receipt.outcome.is_object()
    {
        return Ok(report(OutcomeVerdict::Violated, "RECEIPT_BINDING"));
    }
    let mut sources = evaluation.sources;
    if let Some(sources) = sources.as_object_mut() {
        sources.insert("outcome".to_owned(), receipt.outcome);
    }
    let decision = Decision::from_clauses(policy::evaluate(&contract.postconditions, &sources)?);
    let (verdict, reason) = match decision.verdict {
        Verdict::Allow => (OutcomeVerdict::Verified, "POSTCONDITIONS_SATISFIED"),
        Verdict::Deny => (OutcomeVerdict::Violated, "POSTCONDITION_VIOLATED"),
        Verdict::Hold => (OutcomeVerdict::Unresolved, "POSTCONDITIONS_UNRESOLVED"),
    };
    Ok(Verification {
        verdict,
        reason,
        clauses: decision.clauses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_policy_preserves_one_unit_in_large_conservation() -> Result<()> {
        let contract = crate::canonical::parse(include_bytes!("../vectors/contracts/S06.json"))?;
        let snapshot = json!({"state": {}, "contract": contract});
        let signer = Signer::generate("authority")?;
        let keys = TrustKeys::new();
        for (credit, expected) in [
            ("1000000000000000000000000000000000000000000", Verdict::Deny),
            (
                "1000000000000000000000000000000000000000001",
                Verdict::Allow,
            ),
        ] {
            let action = json!({"id": "batch-1", "kind": "post-batch", "params": {
                "debits": ["999999999999999999999999999999999999999999", "2"], "credits": [credit]
            }});
            let issuer = Issuer {
                authority: &signer,
                audience: "ledger",
                evidence_keys: &keys,
            };
            let result = authorize_at(issuer, &action, &snapshot, &[], 60, 100)?;
            assert_eq!(result.decision.verdict, expected);
            assert_eq!(result.permit.is_some(), expected == Verdict::Allow);
        }
        Ok(())
    }

    #[test]
    fn offline_verifier_distinguishes_signed_observation_from_contract_compliance() -> Result<()> {
        let authority = Signer::generate("test-authority")?;
        let rail = Signer::generate("test-rail")?;
        let action = json!({"id": "test-1", "kind": "settlement", "params": {"amount": 12500}});
        let snapshot = json!({"state": {}, "contract": {
            "version": 1, "id": "test-settlement", "evidence": [],
            "preconditions": [{"id": "positive", "op": "bounds", "value": {
                "source": "action", "path": ["params", "amount"]}, "minimum": {"literal": 1}}],
            "postconditions": [{"id": "requested-amount", "op": "equal", "left": {
                "source": "action", "path": ["params", "amount"]}, "right": {
                "source": "outcome", "path": ["settled_amount"]}}]
        }});
        let evidence_keys = TrustKeys::new();
        let issuer = Issuer {
            authority: &authority,
            audience: "rail",
            evidence_keys: &evidence_keys,
        };
        let permit = authorize_at(issuer, &action, &snapshot, &[], 60, 100)?
            .permit
            .ok_or_else(|| Error::new("TEST", "expected permit"))?;
        let binding = digest("permit", &json_value(&permit)?)?;
        let permit_keys =
            TrustKeys::from([(authority.id().to_owned(), authority.public_key().to_owned())]);
        let body = decode_permit(&permit, &permit_keys)?;
        let receipt_keys = TrustKeys::from([(rail.id().to_owned(), rail.public_key().to_owned())]);
        let trust = Trust {
            permit_keys,
            receipt_keys,
            evidence_keys,
        };
        let mut request = VerificationRequest {
            action,
            snapshot,
            evidence: Vec::new(),
            permit,
            receipt: None,
            trust,
        };
        assert_eq!(
            verify_receipt(&request)?.verdict,
            OutcomeVerdict::Unresolved
        );
        for (amount, expected) in [
            (12501, OutcomeVerdict::Violated),
            (12500, OutcomeVerdict::Verified),
        ] {
            request.receipt = Some(sign(
                &rail,
                "receipt",
                &json!({
                    "permit_id": body.id, "permit_digest": binding, "outcome": {"settled_amount": amount}
                }),
            )?);
            assert_eq!(verify_receipt(&request)?.verdict, expected);
        }
        Ok(())
    }
}

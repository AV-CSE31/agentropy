//! Known gaps in the permit path, recorded by the December 2026 audit.
//!
//! Each test asserts what the permit path does today, so a change to that
//! behaviour fails here and has to be acknowledged. The behaviour a user
//! needs is provided by the action gate and tested in `tests/gate.rs`.

use std::path::Path;
use std::sync::Arc;

use agentropy::protocol::{OutcomeVerdict, VerificationRequest};
use agentropy::{
    Envelope, Error, ExecutionStatus, Kernel, KernelConfig, MockRail, Result, Signer, SqliteStore,
    SystemClock, Trust, TrustKeys, Verdict, issue_evidence, verify_receipt,
};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("../examples/invoice-payment.json");

fn test_error(error: impl std::fmt::Display) -> Error {
    Error::new("TEST_ERROR", error.to_string())
}

struct Desk {
    kernel: Kernel,
    snapshot: Value,
    invoice_signer: Signer,
    trust: Trust,
    fixture: Value,
}

fn field(value: &Value, pointer: &str) -> Result<Value> {
    value
        .pointer(pointer)
        .cloned()
        .ok_or_else(|| test_error(format!("fixture lacks {pointer}")))
}

fn keys(signer: &Signer) -> TrustKeys {
    TrustKeys::from([(signer.id().to_owned(), signer.public_key().to_owned())])
}

fn desk(database: &Path, snapshot: Option<Value>) -> Result<Desk> {
    let fixture: Value = serde_json::from_str(FIXTURE).map_err(test_error)?;
    let snapshot = match snapshot {
        Some(snapshot) => snapshot,
        None => field(&fixture, "/snapshot")?,
    };
    let authority = Signer::generate("finance-approval")?;
    let receipt_signer = Signer::generate("mock-payment-rail")?;
    let invoice_signer = Signer::generate("accounts-payable")?;
    let trust = Trust {
        permit_keys: keys(&authority),
        receipt_keys: keys(&receipt_signer),
        evidence_keys: keys(&invoice_signer),
    };
    let provided = snapshot.clone();
    let kernel = Kernel::new(KernelConfig {
        authority,
        receipt_signer,
        audience: "invoice-executor".to_owned(),
        evidence_keys: keys(&invoice_signer),
        clock: Arc::new(SystemClock),
        state_provider: Arc::new(move |_: &Value| Ok(provided.clone())),
        store: Arc::new(SqliteStore::open(database)?),
        rail: Arc::new(MockRail::open(database, field(&fixture, "/mock_outcome")?)?),
    })?;
    Ok(Desk {
        kernel,
        snapshot,
        invoice_signer,
        trust,
        fixture,
    })
}

impl Desk {
    fn pay(&self, action: &Value, claims: &Value) -> Result<(Vec<Envelope>, Envelope, Envelope)> {
        let evidence = vec![issue_evidence(
            &self.invoice_signer,
            action,
            &self.snapshot,
            "invoice",
            claims,
        )?];
        let authorized = self.kernel.authorize(action, &evidence, 60)?;
        assert_eq!(authorized.decision.verdict, Verdict::Allow);
        let permit = authorized
            .permit
            .ok_or_else(|| test_error("ALLOW issued no permit"))?;
        let executed = self.kernel.execute(action, &permit)?;
        assert_eq!(executed.status, ExecutionStatus::Completed);
        let receipt = executed
            .receipt
            .ok_or_else(|| test_error("no receipt for a completed execution"))?;
        Ok((evidence, permit, receipt))
    }
}

fn effects(database: &Path) -> Result<i64> {
    rusqlite::Connection::open(database)
        .and_then(|connection| {
            connection.query_row("SELECT COUNT(*) FROM mock_effects", [], |row| row.get(0))
        })
        .map_err(test_error)
}

/// Gap: a permit is single-use, but nothing ties an invoice to one permit,
/// and the budget in the snapshot never moves.
/// Gate: `a_repeated_payment_returns_the_first_result_and_pays_once` and
/// `the_budget_falls_with_each_payment_and_recovers_after_the_window`.
#[test]
fn one_invoice_is_paid_once_per_action_id_and_the_budget_never_falls() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let database = directory.path().join("payments.sqlite");
    let desk = desk(&database, None)?;
    let claims = field(&desk.fixture, "/invoice_claims")?;
    let amount = field(&desk.fixture, "/action/params/amount_minor")?
        .as_i64()
        .ok_or_else(|| test_error("fixture amount"))?;
    let budget = field(&desk.snapshot, "/state/remaining_budget_minor")?
        .as_i64()
        .ok_or_else(|| test_error("fixture budget"))?;
    for suffix in ["", "-again", "-third"] {
        let mut action = field(&desk.fixture, "/action")?;
        if let Some(fields) = action.as_object_mut() {
            fields.insert(
                "id".to_owned(),
                json!(format!("invoice-payment-0142{suffix}")),
            );
        }
        desk.pay(&action, &claims)?;
    }
    assert_eq!(effects(&database)?, 3, "one invoice, three settlements");
    assert!(
        amount.saturating_mul(3) > budget,
        "and the budget is passed"
    );
    Ok(())
}

/// Gap: the only rail the executable can use returns one constant outcome,
/// so any invoice except the fixture's fails verification after it is paid.
/// Gate: `any_valid_invoice_verifies_and_its_receipt_checks_offline`.
#[test]
fn a_second_valid_invoice_is_executed_and_then_reported_violated() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let desk = desk(&directory.path().join("payments.sqlite"), None)?;
    let action = json!({
        "id": "invoice-payment-0999",
        "kind": "invoice_payment",
        "params": {"invoice_id": "INV-2026-0999", "vendor_id": "northstar-printing",
                   "currency": "USD", "amount_minor": 500},
    });
    let claims = field(&action, "/params")?;
    let (evidence, permit, receipt) = desk.pay(&action, &claims)?;
    let verified = verify_receipt(&VerificationRequest {
        action,
        snapshot: desk.snapshot.clone(),
        evidence,
        permit,
        receipt: Some(receipt),
        trust: desk.trust,
    })?;
    assert_eq!(verified.verdict, OutcomeVerdict::Violated);
    Ok(())
}

/// Gap: the contract language has five operators and none of them negates,
/// so "the requester is not the approver" cannot be written.
/// Gate: `negation_and_approver_separation_are_ordinary_policy`.
#[test]
fn a_contract_cannot_say_not_equal() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let fixture: Value = serde_json::from_str(FIXTURE).map_err(test_error)?;
    let mut snapshot = field(&fixture, "/snapshot")?;
    let preconditions = snapshot
        .pointer_mut("/contract/preconditions")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| test_error("fixture preconditions"))?;
    preconditions.push(json!({
        "id": "requester-is-not-approver",
        "op": "not_equal",
        "left": {"source": "action", "path": ["params", "requester"]},
        "right": {"source": "state", "path": ["approver"]},
    }));
    let desk = desk(&directory.path().join("payments.sqlite"), Some(snapshot))?;
    let action = field(&desk.fixture, "/action")?;
    assert_eq!(
        desk.kernel
            .authorize(&action, &[], 60)
            .err()
            .map(|error| error.code),
        Some("INVALID_CONTRACT")
    );
    Ok(())
}

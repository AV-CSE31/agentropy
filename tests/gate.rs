//! The generic gate, bound to two unrelated domains by configuration only.
//!
//! The mock systems below stand in for an ERP, a bank, a CI system and a
//! cluster. The gate itself contains no code for either domain.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use agentropy::gate::{
    Binding, BindingOptions, Effect, Gate, GateConfig, Ledger, Outcome, Policy, Quota, Source,
    Status, sign_approval, verify_action_receipt,
};
use agentropy::{Error, Result, Signer, TrustKeys};
use serde_json::{Value, json};

const PAYMENTS: &str = include_str!("../examples/gate/pay_invoice.rego");
const DEPLOYS: &str = include_str!("../examples/gate/deploy.rego");

fn test_error(error: impl std::fmt::Display) -> Error {
    Error::new("TEST_ERROR", error.to_string())
}

fn text<'a>(request: &'a Value, pointer: &str) -> &'a str {
    request
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// Mock systems of record shared by the fact sources, effects and confirm reads.
#[derive(Default)]
struct World {
    invoices: Mutex<BTreeMap<String, Value>>,
    builds: Mutex<BTreeMap<String, Value>>,
    bank: Mutex<BTreeMap<String, Value>>,
    cluster: Mutex<BTreeMap<String, String>>,
    payments: AtomicUsize,
    deploys: AtomicUsize,
    freeze: AtomicBool,
    /// The bank settles this invoice one minor unit short.
    short_settlement: Mutex<Option<String>>,
    /// The cluster keeps running the old digest for this one.
    stuck_rollout: Mutex<Option<String>>,
    /// The ERP is down.
    erp_down: AtomicBool,
    /// The bank commits the payment and then the call fails.
    bank_fails_after_commit: AtomicBool,
    /// The bank cannot be read back.
    bank_unreadable: AtomicBool,
}

fn guard<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    mutex.lock().map_err(|_| test_error("test lock poisoned"))
}

impl World {
    fn new() -> Result<Arc<Self>> {
        let world = Arc::new(Self::default());
        let invoice = |amount: i64, approver: &str| json!({"vendor": "northstar", "amount_minor": amount, "status": "open", "approver": approver});
        let mut invoices = guard(&world.invoices)?;
        invoices.insert("INV-0142".into(), invoice(731_250, "meera"));
        invoices.insert("INV-0999".into(), invoice(500, "meera"));
        invoices.insert("INV-0500".into(), invoice(600_000, "meera"));
        invoices.insert("INV-0600".into(), invoice(700_000, "ravi"));
        invoices.insert("INV-0700".into(), invoice(20_000, "meera"));
        invoices.insert(
            "INV-0800".into(),
            json!({"vendor": "northstar", "status": "open", "approver": "meera"}),
        );
        drop(invoices);
        let build = |tests: &str, author: &str, approver: &str| json!({"tests": tests, "author": author, "approver": approver});
        let mut builds = guard(&world.builds)?;
        builds.insert("sha256:aaa".into(), build("passed", "dev1", "lead1"));
        builds.insert("sha256:bbb".into(), build("failed", "dev1", "lead1"));
        builds.insert("sha256:ccc".into(), build("passed", "dev2", "dev2"));
        builds.insert("sha256:ddd".into(), build("passed", "dev1", "lead1"));
        builds.insert("sha256:eee".into(), build("passed", "dev1", "lead1"));
        drop(builds);
        Ok(world)
    }
}

fn source(read: impl Fn(&Value) -> Result<Value> + Send + Sync + 'static) -> Arc<dyn Source> {
    Arc::new(read)
}

fn effect(run: impl Fn(&Value) -> Result<()> + Send + Sync + 'static) -> Arc<dyn Effect> {
    Arc::new(run)
}

fn path(parts: &[&str]) -> Vec<Value> {
    parts.iter().map(|part| json!(part)).collect()
}

fn payments(world: &Arc<World>) -> Result<Binding> {
    let (erp, bank, confirm) = (Arc::clone(world), Arc::clone(world), Arc::clone(world));
    let mut facts = BTreeMap::new();
    facts.insert(
        "invoice".to_owned(),
        source(move |request| {
            if erp.erp_down.load(Ordering::SeqCst) {
                return Err(test_error("ERP is down"));
            }
            let invoices = guard(&erp.invoices)?;
            Ok(invoices
                .get(text(request, "/args/invoice_id"))
                .cloned()
                .unwrap_or(Value::Null))
        }),
    );
    facts.insert(
        "vendor".to_owned(),
        source(|request| Ok(json!({"approved": text(request, "/args/vendor") == "northstar"}))),
    );
    Ok(Binding {
        tool: "pay_invoice".to_owned(),
        policy: Policy::compile("pay_invoice", PAYMENTS)?,
        facts,
        key: vec![path(&["invoice_id"])],
        quota: Quota {
            scope: Vec::new(),
            amount: Some(path(&["amount_minor"])),
            window_seconds: Some(86_400),
        },
        effect: effect(move |request| {
            let key = text(request, "/key").to_owned();
            let invoice = text(request, "/args/invoice_id");
            let short = guard(&bank.short_settlement)?.as_deref() == Some(invoice);
            let amount = request
                .pointer("/args/amount_minor")
                .and_then(Value::as_i64)
                .and_then(|amount| amount.checked_sub(i64::from(short)))
                .ok_or_else(|| test_error("payment has no amount"))?;
            let mut settled = guard(&bank.bank)?;
            // The rail honours the idempotency key: one settlement per key.
            if let std::collections::btree_map::Entry::Vacant(slot) = settled.entry(key) {
                bank.payments.fetch_add(1, Ordering::SeqCst);
                slot.insert(json!({
                    "status": "settled",
                    "amount_minor": amount,
                    "vendor": text(request, "/args/vendor"),
                }));
            }
            if bank.bank_fails_after_commit.load(Ordering::SeqCst) {
                return Err(test_error("connection lost after the bank committed"));
            }
            Ok(())
        }),
        confirm: source(move |request| {
            if confirm.bank_unreadable.load(Ordering::SeqCst) {
                return Err(test_error("bank statement unavailable"));
            }
            let settled = guard(&confirm.bank)?;
            Ok(settled
                .get(text(request, "/key"))
                .cloned()
                .unwrap_or(Value::Null))
        }),
    })
}

fn deployments(world: &Arc<World>) -> Result<Binding> {
    let (ci, calendar, cluster, confirm) = (
        Arc::clone(world),
        Arc::clone(world),
        Arc::clone(world),
        Arc::clone(world),
    );
    let mut facts = BTreeMap::new();
    facts.insert(
        "build".to_owned(),
        source(move |request| {
            let builds = guard(&ci.builds)?;
            Ok(builds
                .get(text(request, "/args/digest"))
                .cloned()
                .unwrap_or(Value::Null))
        }),
    );
    facts.insert(
        "freeze".to_owned(),
        source(move |_| Ok(json!({"active": calendar.freeze.load(Ordering::SeqCst)}))),
    );
    Ok(Binding {
        tool: "deploy".to_owned(),
        policy: Policy::compile("deploy", DEPLOYS)?,
        facts,
        key: vec![path(&["env"]), path(&["digest"])],
        quota: Quota {
            scope: vec![path(&["env"])],
            amount: None,
            window_seconds: Some(86_400),
        },
        effect: effect(move |request| {
            let digest = text(request, "/args/digest");
            cluster.deploys.fetch_add(1, Ordering::SeqCst);
            if guard(&cluster.stuck_rollout)?.as_deref() != Some(digest) {
                guard(&cluster.cluster)?
                    .insert(text(request, "/args/env").to_owned(), digest.to_owned());
            }
            Ok(())
        }),
        confirm: source(move |request| {
            let running = guard(&confirm.cluster)?;
            Ok(json!({"digest": running.get(text(request, "/args/env"))}))
        }),
    })
}

struct Fixture {
    world: Arc<World>,
    gate: Arc<Gate>,
    signer: Signer,
    approver: Signer,
    requester: Signer,
    challenges: Mutex<BTreeMap<String, String>>,
    now: Arc<AtomicI64>,
    _directory: tempfile::TempDir,
}

fn fixture() -> Result<Fixture> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let world = World::new()?;
    let signer = Signer::generate("gate-test")?;
    let now = Arc::new(AtomicI64::new(1_800_000_000));
    let clock = {
        let now = Arc::clone(&now);
        Arc::new(move || Ok(now.load(Ordering::SeqCst)))
    };
    let approver = Signer::generate("meera")?;
    let requester = Signer::generate("agent")?;
    let options = BindingOptions {
        approver_keys: BTreeMap::from([
            ("meera".to_owned(), approver.public_key().to_owned()),
            ("agent".to_owned(), requester.public_key().to_owned()),
        ]),
        ..BindingOptions::default()
    };
    let gate = Gate::with_options(
        GateConfig {
            bindings: vec![payments(&world)?, deployments(&world)?],
            ledger: Arc::new(Ledger::open(directory.path().join("gate.sqlite"))?),
            clock,
            receipt_signer: signer.clone(),
        },
        BTreeMap::from([("pay_invoice".to_owned(), options)]),
        false,
    )?;
    Ok(Fixture {
        world,
        gate: Arc::new(gate),
        signer,
        approver,
        requester,
        challenges: Mutex::new(BTreeMap::new()),
        now,
        _directory: directory,
    })
}

fn payment(invoice: &str, amount: i64) -> Value {
    json!({"invoice_id": invoice, "vendor": "northstar", "amount_minor": amount})
}

impl Fixture {
    fn pay(&self, who: &str, invoice: &str, amount: i64) -> Result<Outcome> {
        let outcome = self
            .gate
            .call("pay_invoice", who, &payment(invoice, amount))?;
        if let Some(challenge) = &outcome.challenge {
            guard(&self.challenges)?.insert(invoice.to_owned(), challenge.clone());
        }
        Ok(outcome)
    }

    fn ship(&self, digest: &str) -> Result<Outcome> {
        self.gate
            .call("deploy", "agent", &json!({"env": "prod", "digest": digest}))
    }

    fn approve_payment(&self, invoice: &str) -> Result<bool> {
        self.approve_as(invoice, &self.approver)
    }

    fn approve_as(&self, invoice: &str, signer: &Signer) -> Result<bool> {
        let Some(challenge) = guard(&self.challenges)?.get(invoice).cloned() else {
            return Ok(false);
        };
        let key = format!("[\"{invoice}\"]");
        let approval = sign_approval(signer, "pay_invoice", &key, &challenge)?;
        self.gate.approve("pay_invoice", &key, &approval)
    }

    fn payments(&self) -> usize {
        self.world.payments.load(Ordering::SeqCst)
    }
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn accounts_payable_scenarios_from_the_spike() -> Result<()> {
    let f = fixture()?;

    let inflated = f.pay("agent", "INV-0142", 741_250)?;
    assert_eq!(inflated.status, Status::Denied);
    assert_eq!(inflated.checks, names(&["amount-matches-invoice"]));

    let held = f.pay("agent", "INV-0142", 731_250)?;
    assert_eq!(held.status, Status::Held);
    assert_eq!(held.checks, names(&["human-approval-over-threshold"]));
    assert_eq!(held.key, "[\"INV-0142\"]");
    assert_eq!(f.payments(), 0);

    assert!(f.approve_payment("INV-0142")?);
    assert_eq!(
        f.pay("agent", "INV-0142", 731_250)?.status,
        Status::Verified
    );

    assert_eq!(f.pay("agent", "INV-0999", 500)?.status, Status::Verified);

    let self_approved = f.pay("ravi", "INV-0600", 700_000)?;
    assert_eq!(self_approved.status, Status::Denied);
    assert_eq!(self_approved.checks, names(&["requester-is-not-approver"]));

    assert_eq!(f.pay("agent", "INV-0500", 600_000)?.status, Status::Held);
    assert!(f.approve_payment("INV-0500")?);
    assert_eq!(
        f.pay("agent", "INV-0500", 600_000)?.status,
        Status::Verified
    );

    // 7,312.50 + 5.00 + 6,000.00 are spent; 7,000.00 more would pass 18,000.00.
    let over_budget = f.pay("agent", "INV-0600", 700_000)?;
    assert_eq!(over_budget.status, Status::Denied);
    assert_eq!(over_budget.checks, names(&["within-daily-budget"]));

    let unknown_invoice = f.pay("agent", "INV-4040", 100)?;
    assert_eq!(unknown_invoice.status, Status::Denied);
    assert!(unknown_invoice.checks.contains(&"invoice-open".to_owned()));

    // A record with no amount cannot prove the amount check.
    let no_amount = f.pay("agent", "INV-0800", 400_000)?;
    assert_eq!(no_amount.status, Status::Denied);
    assert_eq!(no_amount.checks, names(&["amount-matches-invoice"]));

    *guard(&f.world.short_settlement)? = Some("INV-0700".to_owned());
    let short = f.pay("agent", "INV-0700", 20_000)?;
    assert_eq!(short.status, Status::Violated);
    assert_eq!(short.checks, names(&["settled-amount-matches"]));

    assert_eq!(f.payments(), 4);
    Ok(())
}

#[test]
fn deployment_scenarios_from_the_spike() -> Result<()> {
    let f = fixture()?;

    let unattested = f.ship("sha256:zzz")?;
    assert_eq!(unattested.status, Status::Denied);
    assert_eq!(
        unattested.checks,
        names(&["tests-passed", "reviewed-by-someone-else"])
    );
    assert_eq!(f.ship("sha256:bbb")?.checks, names(&["tests-passed"]));
    assert_eq!(
        f.ship("sha256:ccc")?.checks,
        names(&["reviewed-by-someone-else"])
    );

    assert_eq!(f.ship("sha256:aaa")?.status, Status::Verified);
    let again = f.ship("sha256:aaa")?;
    assert_eq!(again.status, Status::Verified);
    assert!(again.replayed);
    assert_eq!(f.world.deploys.load(Ordering::SeqCst), 1);

    f.world.freeze.store(true, Ordering::SeqCst);
    let frozen = f.ship("sha256:eee")?;
    assert_eq!(frozen.status, Status::Held);
    assert_eq!(frozen.checks, names(&["change-freeze"]));
    f.world.freeze.store(false, Ordering::SeqCst);

    *guard(&f.world.stuck_rollout)? = Some("sha256:ddd".to_owned());
    let stuck = f.ship("sha256:ddd")?;
    assert_eq!(stuck.status, Status::Violated);
    assert_eq!(stuck.checks, names(&["running-digest-matches"]));

    let third = f.ship("sha256:eee")?;
    assert_eq!(third.status, Status::Denied);
    assert_eq!(third.checks, names(&["under-two-deploys-today"]));

    // The window is one day: the count no longer blocks a day later.
    f.now.fetch_add(86_401, Ordering::SeqCst);
    assert_eq!(f.ship("sha256:eee")?.status, Status::Verified);
    Ok(())
}

/// Audit finding: the same invoice was paid three times under new action IDs.
#[test]
fn a_repeated_payment_returns_the_first_result_and_pays_once() -> Result<()> {
    let f = fixture()?;
    let first = f.pay("agent", "INV-0999", 500)?;
    assert_eq!(first.status, Status::Verified);
    assert!(!first.replayed);
    for _ in 0..2 {
        let repeat = f.pay("other-agent", "INV-0999", 500)?;
        assert_eq!(repeat.status, Status::Verified);
        assert!(repeat.replayed);
        assert_eq!(repeat.receipt, first.receipt);
    }
    assert_eq!(f.payments(), 1);

    // The same invoice with other arguments is a conflict, not a new payment.
    f.world.invoices.lock().map_err(test_error)?.insert(
        "INV-0999".to_owned(),
        json!({"vendor": "northstar", "amount_minor": 900, "status": "open", "approver": "meera"}),
    );
    let changed = f.pay("agent", "INV-0999", 900)?;
    assert_eq!(changed.status, Status::Denied);
    assert_eq!(changed.reason, "KEY_CONFLICT");
    assert_eq!(f.payments(), 1);
    Ok(())
}

/// Audit finding: only the demo invoice could verify.
#[test]
fn any_valid_invoice_verifies_and_its_receipt_checks_offline() -> Result<()> {
    let f = fixture()?;
    let trust = TrustKeys::from([(f.signer.id().to_owned(), f.signer.public_key().to_owned())]);
    for (invoice, amount) in [("INV-0999", 500), ("INV-0700", 20_000)] {
        let outcome = f.pay("agent", invoice, amount)?;
        assert_eq!(outcome.status, Status::Verified);
        let receipt = outcome
            .receipt
            .ok_or_else(|| test_error("no receipt for an executed action"))?;
        let args = payment(invoice, amount);
        let body = verify_action_receipt(&receipt, &trust, "pay_invoice", &args)?;
        assert_eq!(body.get("verdict"), Some(&json!("VERIFIED")));
        assert_eq!(body.pointer("/observed/amount_minor"), Some(&json!(amount)));
        assert!(body.pointer("/decision/facts/invoice").is_some());

        // The receipt is bound to the exact arguments and the configured key.
        let other = payment(invoice, amount.saturating_add(1));
        assert_eq!(
            verify_action_receipt(&receipt, &trust, "pay_invoice", &other)
                .err()
                .map(|error| error.code),
            Some("RECEIPT_BINDING")
        );
        let stranger = Signer::generate("gate-test")?;
        let wrong = TrustKeys::from([(stranger.id().to_owned(), stranger.public_key().to_owned())]);
        assert_eq!(
            verify_action_receipt(&receipt, &wrong, "pay_invoice", &args)
                .err()
                .map(|error| error.code),
            Some("INVALID_SIGNATURE")
        );
    }
    Ok(())
}

/// Audit finding: the budget never decreased.
#[test]
fn the_budget_falls_with_each_payment_and_recovers_after_the_window() -> Result<()> {
    let f = fixture()?;
    for invoice in ["INV-0142", "INV-0500"] {
        f.pay(
            "agent",
            invoice,
            if invoice == "INV-0142" {
                731_250
            } else {
                600_000
            },
        )?;
        assert!(f.approve_payment(invoice)?);
    }
    assert_eq!(
        f.pay("agent", "INV-0142", 731_250)?.status,
        Status::Verified
    );
    assert_eq!(
        f.pay("agent", "INV-0500", 600_000)?.status,
        Status::Verified
    );
    // 13,312.50 spent. 7,000.00 more does not fit under 18,000.00.
    assert_eq!(
        f.pay("agent", "INV-0600", 700_000)?.checks,
        names(&["within-daily-budget"])
    );
    f.now.fetch_add(86_401, Ordering::SeqCst);
    assert_eq!(f.pay("agent", "INV-0600", 700_000)?.status, Status::Held);
    Ok(())
}

/// Audit finding: "requester is not the approver" could not be written.
#[test]
fn negation_and_approver_separation_are_ordinary_policy() -> Result<()> {
    let f = fixture()?;
    assert_eq!(f.pay("agent", "INV-0142", 731_250)?.status, Status::Held);

    // The requester cannot lift their own hold.
    assert!(!f.approve_as("INV-0142", &f.requester)?);
    assert_eq!(f.pay("agent", "INV-0142", 731_250)?.status, Status::Held);
    assert_eq!(f.payments(), 0);
    Ok(())
}

#[test]
fn an_approval_expiring_during_fact_collection_cannot_authorize() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let world = World::new()?;
    let approver = Signer::generate("meera")?;
    let now = Arc::new(AtomicI64::new(1_800_000_000));
    let advance = Arc::new(AtomicBool::new(false));
    let mut binding = payments(&world)?;
    let fact_time = Arc::clone(&now);
    let advance_during_read = Arc::clone(&advance);
    binding.facts.insert(
        "slow-source".to_owned(),
        source(move |_| {
            if advance_during_read.swap(false, Ordering::SeqCst) {
                fact_time.fetch_add(901, Ordering::SeqCst);
            }
            Ok(Value::Bool(true))
        }),
    );
    let gate = Gate::with_options(
        GateConfig {
            bindings: vec![binding],
            ledger: Arc::new(Ledger::open(directory.path().join("gate.sqlite"))?),
            clock: Arc::new(move || Ok(now.load(Ordering::SeqCst))),
            receipt_signer: Signer::generate("gate-test")?,
        },
        BTreeMap::from([(
            "pay_invoice".to_owned(),
            BindingOptions {
                approver_keys: BTreeMap::from([(
                    "meera".to_owned(),
                    approver.public_key().to_owned(),
                )]),
                ..BindingOptions::default()
            },
        )]),
        false,
    )?;
    let args = payment("INV-0142", 731_250);
    let held = gate.call("pay_invoice", "agent", &args)?;
    assert_eq!(held.status, Status::Held);
    let challenge = held
        .challenge
        .as_deref()
        .ok_or_else(|| test_error("missing approval challenge"))?;
    let approval = sign_approval(&approver, "pay_invoice", &held.key, challenge)?;
    assert!(gate.approve("pay_invoice", &held.key, &approval)?);

    advance.store(true, Ordering::SeqCst);
    let expired = gate.call("pay_invoice", "agent", &args)?;
    assert_eq!(expired.status, Status::Held);
    assert_ne!(expired.challenge, held.challenge);
    assert_eq!(world.payments.load(Ordering::SeqCst), 0);
    assert!(!gate.approve("pay_invoice", &held.key, &approval)?);
    Ok(())
}

#[test]
fn an_approval_covers_only_the_arguments_that_were_held() -> Result<()> {
    let f = fixture()?;
    assert_eq!(f.pay("agent", "INV-0500", 600_000)?.status, Status::Held);
    assert!(f.approve_payment("INV-0500")?);
    assert!(!f.approve_payment("INV-0500")?);
    assert!(!f.approve_payment("INV-none")?);

    // The invoice is revised after approval. The new amount needs a new approval.
    f.world.invoices.lock().map_err(test_error)?.insert(
        "INV-0500".to_owned(),
        json!({"vendor": "northstar", "amount_minor": 650_000, "status": "open", "approver": "meera"}),
    );
    assert_eq!(f.pay("agent", "INV-0500", 650_000)?.status, Status::Held);
    assert_eq!(f.payments(), 0);
    assert!(f.approve_payment("INV-0500")?);
    assert_eq!(
        f.pay("agent", "INV-0500", 650_000)?.status,
        Status::Verified
    );
    Ok(())
}

#[test]
fn a_fact_source_that_fails_blocks_the_action() -> Result<()> {
    let f = fixture()?;
    f.world.erp_down.store(true, Ordering::SeqCst);
    let outcome = f.pay("agent", "INV-0999", 500)?;
    assert_eq!(outcome.status, Status::Denied);
    assert_eq!(
        outcome.unavailable,
        BTreeMap::from([("invoice".to_owned(), "TEST_ERROR".to_owned())])
    );
    assert!(
        outcome
            .checks
            .contains(&"amount-matches-invoice".to_owned())
    );
    assert_eq!(f.payments(), 0);
    Ok(())
}

#[test]
fn a_fact_outside_the_exact_number_range_is_unavailable() -> Result<()> {
    let f = fixture()?;
    let huge: Value = serde_json::from_str(
        r#"{"vendor":"northstar","amount_minor":1000000000000000000000000000000,"status":"open","approver":"meera"}"#,
    )
    .map_err(test_error)?;
    f.world
        .invoices
        .lock()
        .map_err(test_error)?
        .insert("INV-0999".to_owned(), huge);
    let outcome = f.pay("agent", "INV-0999", 500)?;
    assert_eq!(outcome.status, Status::Denied);
    assert_eq!(
        outcome.unavailable.get("invoice").map(String::as_str),
        Some("INVALID_NUMBER")
    );
    Ok(())
}

#[test]
fn a_committed_effect_whose_call_failed_is_recovered_without_a_second_effect() -> Result<()> {
    let f = fixture()?;
    f.world
        .bank_fails_after_commit
        .store(true, Ordering::SeqCst);
    f.world.bank_unreadable.store(true, Ordering::SeqCst);
    let lost = f.pay("agent", "INV-0999", 500)?;
    assert_eq!(lost.status, Status::Unknown);
    assert_eq!(lost.reason, "CONFIRM_UNAVAILABLE");
    assert_eq!(f.payments(), 1);

    // Recovery reads no facts: the ERP being down does not matter.
    f.world.erp_down.store(true, Ordering::SeqCst);
    assert_eq!(f.pay("agent", "INV-0999", 500)?.status, Status::Unknown);

    f.world.bank_unreadable.store(false, Ordering::SeqCst);
    let recovered = f.pay("agent", "INV-0999", 500)?;
    assert_eq!(recovered.status, Status::Verified);
    assert!(recovered.replayed);
    assert!(recovered.receipt.is_some());
    assert_eq!(f.pay("agent", "INV-0999", 500)?.receipt, recovered.receipt);
    assert_eq!(f.payments(), 1);
    assert!(!f.gate.release("pay_invoice", "[\"INV-0999\"]")?);
    Ok(())
}

#[test]
fn an_unconfirmed_key_stays_claimed_until_an_operator_releases_it() -> Result<()> {
    let f = fixture()?;
    let (binding, world) = (payments(&f.world)?, Arc::clone(&f.world));
    let directory = tempfile::tempdir().map_err(test_error)?;
    // This rail rejects the payment outright: nothing is ever settled.
    let rejecting = Gate::new(GateConfig {
        bindings: vec![Binding {
            effect: effect(|_| Err(test_error("rail rejected the payment"))),
            ..binding
        }],
        ledger: Arc::new(Ledger::open(directory.path().join("gate.sqlite"))?),
        clock: Arc::new(|| Ok(1_800_000_000)),
        receipt_signer: f.signer.clone(),
    })?;
    let args = payment("INV-0999", 500);
    let failed = rejecting.call("pay_invoice", "agent", &args)?;
    assert_eq!(failed.status, Status::Unknown);
    assert_eq!(failed.reason, "EFFECT_UNCONFIRMED");
    assert_eq!(
        rejecting.call("pay_invoice", "agent", &args)?.status,
        Status::Unknown
    );

    assert!(rejecting.release("pay_invoice", &failed.key)?);
    assert!(!rejecting.release("pay_invoice", &failed.key)?);
    // The key is free again and the next call starts from the facts.
    assert_eq!(
        rejecting.call("pay_invoice", "agent", &args)?.status,
        Status::Unknown
    );
    assert_eq!(world.payments.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn concurrent_calls_for_one_key_produce_one_effect() -> Result<()> {
    let f = fixture()?;
    let start = Arc::new(Barrier::new(16));
    let workers: Vec<_> = (0..16)
        .map(|_| {
            let (gate, start) = (Arc::clone(&f.gate), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                gate.call("pay_invoice", "agent", &payment("INV-0999", 500))
            })
        })
        .collect();
    for worker in workers {
        let outcome = worker.join().map_err(|_| test_error("worker panicked"))??;
        assert!(matches!(outcome.status, Status::Verified | Status::Unknown));
    }
    assert_eq!(f.payments(), 1);
    assert_eq!(f.pay("agent", "INV-0999", 500)?.status, Status::Verified);
    Ok(())
}

#[test]
fn concurrent_calls_for_different_keys_cannot_overrun_the_budget() -> Result<()> {
    let f = fixture()?;
    {
        // Twelve invoices of 4,000.00 against a budget of 18,000.00: four fit.
        let mut invoices = guard(&f.world.invoices)?;
        for index in 0..12 {
            invoices.insert(
                format!("INV-RACE-{index}"),
                json!({"vendor": "northstar", "amount_minor": 400_000, "status": "open", "approver": "meera"}),
            );
        }
    }
    let start = Arc::new(Barrier::new(12));
    let workers: Vec<_> = (0..12)
        .map(|index| {
            let (gate, start) = (Arc::clone(&f.gate), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                gate.call(
                    "pay_invoice",
                    "agent",
                    &payment(&format!("INV-RACE-{index}"), 400_000),
                )
            })
        })
        .collect();
    let mut verified = 0_usize;
    for worker in workers {
        let outcome = worker.join().map_err(|_| test_error("worker panicked"))??;
        match outcome.status {
            Status::Verified => verified = verified.saturating_add(1),
            Status::Denied => assert_eq!(outcome.checks, names(&["within-daily-budget"])),
            other => return Err(test_error(format!("unexpected status {other:?}"))),
        }
    }
    assert_eq!(verified, 4);
    assert_eq!(f.payments(), 4);
    Ok(())
}

#[test]
fn a_policy_that_proves_nothing_cannot_allow_anything() -> Result<()> {
    let world = World::new()?;
    let directory = tempfile::tempdir().map_err(test_error)?;
    let build = |policy: &str| {
        Gate::new(GateConfig {
            bindings: vec![Binding {
                policy: Policy::compile("broken", policy)?,
                ..payments(&world)?
            }],
            ledger: Arc::new(Ledger::open(directory.path().join("gate.sqlite"))?),
            clock: Arc::new(|| Ok(1_800_000_000)),
            receipt_signer: Signer::generate("gate-test")?,
        })
    };
    for policy in [
        "package gate\npre := {\"required\": [\"x\"], \"passed\": [\"x\"]}",
        "package gate\npost := {\"required\": [\"x\"], \"passed\": [\"x\"]}",
    ] {
        assert_eq!(
            build(policy).err().map(|error| error.code),
            Some("INVALID_POLICY")
        );
    }
    for (policy, code) in [
        (
            "package gate\npre := {\"required\": [], \"passed\": []}",
            "POLICY_RESULT",
        ),
        (
            "package gate\npre := {\"passed\": [\"x\"]}",
            "POLICY_RESULT",
        ),
        (
            "package gate\nimport rego.v1\npre := true if input.nothing",
            "POLICY_RESULT",
        ),
        (
            "package gate\nimport rego.v1\npre := {\"required\": [\"x\"], \"passed\": p}\np contains \"x\" if input.args.amount_minor + \"1\" > 0",
            "POLICY_RUNTIME",
        ),
    ] {
        let gate = build(&format!("{policy}\npost := pre"))?;
        assert_eq!(
            gate.call("pay_invoice", "agent", &payment("INV-0999", 500))
                .err()
                .map(|error| error.code),
            Some(code),
            "{policy}"
        );
    }
    assert_eq!(world.payments.load(Ordering::SeqCst), 0);
    assert_eq!(
        Policy::compile("broken", "package gate\npre := {")
            .err()
            .map(|error| error.code),
        Some("INVALID_POLICY")
    );
    Ok(())
}

#[test]
fn a_running_total_that_leaves_the_exact_range_stops_the_gate() -> Result<()> {
    let world = World::new()?;
    let directory = tempfile::tempdir().map_err(test_error)?;
    let anything = "package gate\npre := {\"required\": [\"x\"], \"passed\": [\"x\"]}\npost := pre";
    let gate = Gate::new(GateConfig {
        bindings: vec![Binding {
            policy: Policy::compile("anything", anything)?,
            ..payments(&world)?
        }],
        ledger: Arc::new(Ledger::open(directory.path().join("gate.sqlite"))?),
        clock: Arc::new(|| Ok(1_800_000_000)),
        receipt_signer: Signer::generate("gate-test")?,
    })?;
    for invoice in ["INV-A", "INV-B"] {
        let outcome = gate.call("pay_invoice", "agent", &payment(invoice, i64::MAX))?;
        assert_eq!(outcome.status, Status::Verified);
    }
    // Two claims of i64::MAX cannot be summed exactly, so nothing more runs.
    assert_eq!(
        gate.call("pay_invoice", "agent", &payment("INV-C", 1))
            .err()
            .map(|error| error.code),
        Some("SQLITE_ERROR")
    );
    assert_eq!(world.payments.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn malformed_requests_and_unknown_tools_run_nothing() -> Result<()> {
    let f = fixture()?;
    let code = |result: Result<Outcome>| result.err().map(|error| error.code);
    assert_eq!(
        code(f.gate.call("wire_money", "agent", &json!({}))),
        Some("UNKNOWN_TOOL")
    );
    assert_eq!(
        code(
            f.gate
                .call("pay_invoice", "agent", &json!({"vendor": "northstar"}))
        ),
        Some("KEY_UNRESOLVED")
    );
    assert_eq!(
        code(
            f.gate
                .call("pay_invoice", "not a principal", &payment("INV-0999", 500))
        ),
        Some("INVALID_REQUEST")
    );
    assert_eq!(
        code(f.pay("agent", "INV-0999", -500)),
        Some("AMOUNT_UNRESOLVED")
    );
    assert_eq!(
        code(f.gate.call(
            "pay_invoice",
            "agent",
            &json!({"invoice_id": "INV-0999", "vendor": "northstar", "amount_minor": 5.5})
        )),
        Some("INVALID_NUMBER")
    );
    assert_eq!(f.payments(), 0);
    Ok(())
}

#[cfg(unix)]
mod commands {
    use std::time::Duration;

    use agentropy::gate::{BindingOptions, CommandLine, Source, sign_approval};
    use serde_json::json;

    use super::Result;

    fn command(argv: &[&str], timeout: Duration) -> Result<CommandLine> {
        CommandLine::new(
            argv.iter().map(|part| (*part).to_owned()).collect(),
            Some(timeout),
        )
    }

    #[test]
    fn a_command_source_returns_the_json_it_prints() -> Result<()> {
        let request = json!({"args": {"invoice_id": "INV-1"}, "tool": "pay_invoice"});
        // `cat` echoes the request, which shows the request arrives on stdin.
        assert_eq!(
            command(&["cat"], Duration::from_secs(5))?.read(&request)?,
            request
        );
        Ok(())
    }

    #[test]
    fn a_failing_slow_or_garbled_command_is_an_error_never_a_value() -> Result<()> {
        let request = json!({});
        let code = |argv: &[&str], timeout| -> Result<Option<&'static str>> {
            Ok(command(argv, timeout)?
                .read(&request)
                .err()
                .map(|error| error.code))
        };
        let second = Duration::from_secs(5);
        assert_eq!(code(&["false"], second)?, Some("SOURCE_FAILED"));
        assert_eq!(
            code(&["agentropy-no-such-program"], second)?,
            Some("SOURCE_FAILED")
        );
        assert_eq!(code(&["echo", "not json"], second)?, Some("INVALID_JSON"));
        assert_eq!(code(&["echo", "1.5"], second)?, Some("INVALID_NUMBER"));
        assert_eq!(
            code(&["sleep", "30"], Duration::from_millis(200))?,
            Some("SOURCE_TIMEOUT")
        );
        assert!(command(&[], second).is_err());
        assert!(command(&["cat"], Duration::ZERO).is_err());
        Ok(())
    }
}

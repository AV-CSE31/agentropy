//! A generic gate for tool calls that change something.
//!
//! For every call the gate fetches facts itself, decides with a user-written
//! policy, claims a business key, runs the effect once and confirms the result.
//! A [`Binding`] supplies those five answers for one tool. The gate holds no
//! domain knowledge.

mod command;
mod ledger;
mod policy;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path as FilePath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::canonical::{digest, encode, normalize, parse};
use crate::signing::{Envelope, Signer, TrustKeys, sign, verify};
use crate::{Clock, Error, Result, SystemClock, identifier};

pub use command::CommandLine;
pub use ledger::Ledger;
pub use policy::{Checks, FixtureReport, FixtureRequest, Policy};

use ledger::{Claimed, Entry, PENDING, REJECTED, Row, UNKNOWN, VERIFIED, VIOLATED};

const MAX_FACTS: usize = 32;
const MAX_KEY_BYTES: usize = 512;
const MAX_OBSERVED_BYTES: usize = 262_144;
const CLAIM_ATTEMPTS: usize = 16;

/// A read-only lookup the gate runs itself: a fact before, or a confirmation after.
pub trait Source: Send + Sync {
    fn read(&self, request: &Value) -> Result<Value>;
}

impl<F> Source for F
where
    F: Fn(&Value) -> Result<Value> + Send + Sync,
{
    fn read(&self, request: &Value) -> Result<Value> {
        self(request)
    }
}

/// The real action. Forward `execution_key` as the downstream idempotency key.
pub trait Effect: Send + Sync {
    fn run(&self, request: &Value) -> Result<()>;

    fn run_attempt(&self, request: &Value) -> Result<EffectReport> {
        self.run(request).map(|()| EffectReport::Succeeded)
    }
}

impl<F> Effect for F
where
    F: Fn(&Value) -> Result<()> + Send + Sync,
{
    fn run(&self, request: &Value) -> Result<()> {
        self(request)
    }
}

/// Steps from the call's arguments to one value. Strings select object
/// members and non-negative integers select array elements.
pub type Path = Vec<Value>;

/// How one tool's calls add to a running total.
#[derive(Clone, Debug, Default)]
pub struct Quota {
    /// Argument values that select the total a call counts against.
    pub scope: Vec<Path>,
    /// The argument added to `ledger.used`. Each call adds one when absent.
    pub amount: Option<Path>,
    /// Only calls claimed within this many seconds count. All calls when absent.
    pub window_seconds: Option<i64>,
}

/// Everything the gate needs to know about one tool.
pub struct Binding {
    pub tool: String,
    pub policy: Policy,
    pub facts: BTreeMap<String, Arc<dyn Source>>,
    /// Argument values that identify what must happen at most once.
    pub key: Vec<Path>,
    pub quota: Quota,
    pub effect: Arc<dyn Effect>,
    pub confirm: Arc<dyn Source>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Allowed,
    Rejected,
    Shadow,
    /// A required check was not proven. Nothing ran.
    Denied,
    /// The policy asks for a human approval. Nothing ran.
    Held,
    /// The effect ran and its postconditions hold.
    Verified,
    /// The effect ran and a postcondition does not hold.
    Violated,
    /// The key is claimed but the result could not be confirmed either way.
    Unknown,
}

/// The gate's answer to one call.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub status: Status,
    /// The business key, used to approve or release this request.
    pub key: String,
    /// A stable code for why the call ended this way.
    pub reason: String,
    /// The unmet checks or raised holds behind `reason`.
    pub checks: Vec<String>,
    /// Facts that could not be fetched, with the failure code for each.
    pub unavailable: BTreeMap<String, String>,
    /// Signed record of an executed action. Present for VERIFIED and VIOLATED.
    pub receipt: Option<Envelope>,
    /// True when this is the stored result of an earlier call with the same key.
    pub replayed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Status>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum EffectReport {
    Succeeded,
    Unknown,
    NoEffect,
}

impl EffectReport {
    fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "ok",
            Self::Unknown => "error",
            Self::NoEffect => "no_effect",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyLifecycle {
    #[default]
    OnceEver,
    OncePerWindow {
        seconds: i64,
    },
    RetryFailed,
}

impl KeyLifecycle {
    fn reopens(self, row: &Row, now: i64) -> bool {
        if row.status == "released" {
            return true;
        }
        match self {
            Self::OnceEver => false,
            Self::OncePerWindow { seconds } => {
                row.result.is_some() && now.saturating_sub(row.created_at) >= seconds
            }
            Self::RetryFailed => matches!(row.status.as_str(), REJECTED | VIOLATED),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BindingOptions {
    pub key_lifecycle: KeyLifecycle,
    pub approver_keys: TrustKeys,
    pub external_effect: bool,
}

impl Outcome {
    fn new(status: Status, key: &str, reason: &str) -> Self {
        Self {
            status,
            key: key.to_owned(),
            reason: reason.to_owned(),
            checks: Vec::new(),
            unavailable: BTreeMap::new(),
            receipt: None,
            replayed: false,
            intent: None,
            request: None,
            challenge: None,
            decision: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    tool: String,
    key: String,
    challenge: String,
    approver: String,
}

pub fn sign_approval(signer: &Signer, tool: &str, key: &str, challenge: &str) -> Result<Envelope> {
    if !valid_token(challenge) || !identifier(tool) || key.len() > MAX_KEY_BYTES {
        return Err(Error::new(
            "APPROVAL_BINDING",
            "invalid tool, key or challenge",
        ));
    }
    sign(
        signer,
        "gate-approval",
        &json!({
            "tool": tool, "key": key, "challenge": challenge, "approver": signer.id(),
        }),
    )
}

fn random_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| Error::new("RANDOM", error.to_string()))?;
    Ok(hex::encode(bytes))
}

fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

type Facts = (
    Map<String, Value>,
    Map<String, Value>,
    BTreeMap<String, String>,
);

fn fetch_facts(binding: &Binding, request: &Value) -> Facts {
    let mut facts = Map::new();
    let mut fact_digests = Map::new();
    let mut unavailable = BTreeMap::new();
    for (name, source) in &binding.facts {
        match source
            .read(request)
            .and_then(|fact| normalize(&fact))
            .and_then(|fact| {
                let fingerprint = digest("gate-fact", &fact)?;
                Ok((fact, fingerprint))
            }) {
            Ok((fact, fingerprint)) => {
                fact_digests.insert(name.clone(), Value::String(fingerprint));
                facts.insert(name.clone(), fact);
            }
            Err(error) => {
                unavailable.insert(name.clone(), error.code.to_owned());
            }
        }
    }
    (facts, fact_digests, unavailable)
}

pub struct GateConfig {
    pub bindings: Vec<Binding>,
    pub ledger: Arc<Ledger>,
    pub clock: Arc<dyn Clock>,
    pub receipt_signer: Signer,
}

pub struct Gate {
    bindings: BTreeMap<String, Binding>,
    options: BTreeMap<String, BindingOptions>,
    shadow: bool,
    ledger: Arc<Ledger>,
    clock: Arc<dyn Clock>,
    receipt_signer: Signer,
}

fn invalid(detail: &str) -> Error {
    Error::new("INVALID_BINDING", detail)
}

fn valid_path(path: &Path) -> bool {
    !path.is_empty()
        && path.len() <= 32
        && path
            .iter()
            .all(|part| part.is_string() || part.as_u64().is_some())
}

fn resolve<'a>(root: &'a Value, path: &Path) -> Option<&'a Value> {
    path.iter().try_fold(root, |value, part| match part {
        Value::String(name) => value.get(name),
        Value::Number(index) => value.get(usize::try_from(index.as_u64()?).ok()?),
        _ => None,
    })
}

/// Canonical JSON list of the scalar argument values at `paths`.
fn selected(args: &Value, paths: &[Path], code: &'static str) -> Result<String> {
    let values = paths
        .iter()
        .map(|path| {
            resolve(args, path)
                .filter(|value| value.is_string() || value.is_i64())
                .cloned()
                .ok_or_else(|| Error::new(code, "arguments lack a text or integer key field"))
        })
        .collect::<Result<Vec<Value>>>()?;
    let text = String::from_utf8(encode(&Value::Array(values))?)
        .map_err(|error| Error::new(code, error.to_string()))?;
    if text.len() > MAX_KEY_BYTES {
        return Err(Error::new(code, "key exceeds the byte limit"));
    }
    Ok(text)
}

fn stored<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    serde_json::from_value(parse(bytes)?)
        .map_err(|error| Error::new("LEDGER_STATE", error.to_string()))
}

fn wire<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    encode(&serde_json::to_value(value).map_err(|error| Error::new("OUTPUT", error.to_string()))?)
}

impl Gate {
    pub fn new(config: GateConfig) -> Result<Self> {
        Self::with_options(config, BTreeMap::new(), false)
    }

    pub fn with_options(
        config: GateConfig,
        options: BTreeMap<String, BindingOptions>,
        shadow: bool,
    ) -> Result<Self> {
        // Fail at start-up, before any effect, if the signer cannot sign.
        sign(&config.receipt_signer, "action", &json!({"probe": true}))?;
        let mut bindings = BTreeMap::new();
        for binding in config.bindings {
            let quota = &binding.quota;
            if !identifier(&binding.tool)
                || binding.key.is_empty()
                || !binding.key.iter().all(valid_path)
                || !quota.scope.iter().all(valid_path)
                || !quota.amount.as_ref().is_none_or(valid_path)
                || quota.window_seconds.is_some_and(|window| window <= 0)
                || binding.facts.len() > MAX_FACTS
                || !binding.facts.keys().all(|name| identifier(name))
            {
                return Err(invalid("binding does not match the gate's limits"));
            }
            if bindings.contains_key(&binding.tool) {
                return Err(invalid("two bindings name the same tool"));
            }
            binding.policy.validate_binding()?;
            bindings.insert(binding.tool.clone(), binding);
        }
        if options.iter().any(|(tool, option)| {
            !bindings.contains_key(tool) || matches!(option.key_lifecycle, KeyLifecycle::OncePerWindow { seconds } if seconds <= 0)
        }) {
            return Err(invalid("invalid key lifecycle or unknown tool options"));
        }
        Ok(Self {
            bindings,
            options,
            shadow,
            ledger: config.ledger,
            clock: config.clock,
            receipt_signer: config.receipt_signer,
        })
    }

    fn binding(&self, tool: &str) -> Result<&Binding> {
        self.bindings
            .get(tool)
            .ok_or_else(|| Error::new("UNKNOWN_TOOL", "no binding for this tool"))
    }

    /// Check and reserve a call, or evaluate it without reserving in advisory mode.
    /// The intent is private to the credential-holding executor.
    pub fn check(
        &self,
        tool: &str,
        principal: &str,
        args: &Value,
        advisory: bool,
        isolate_replay: bool,
    ) -> Result<Outcome> {
        let binding = self.binding(tool)?;
        let options = self.options.get(tool).cloned().unwrap_or_default();
        let args = normalize(args)?;
        if !identifier(principal) || !args.is_object() {
            return Err(Error::new(
                "INVALID_REQUEST",
                "expected a principal identifier and argument object",
            ));
        }
        let key = selected(&args, &binding.key, "KEY_UNRESOLVED")?;
        let args_digest = digest("gate-args", &args)?;
        let owner = isolate_replay.then_some(principal);
        let request = json!({"tool": tool, "principal": principal, "args": args, "key": key});
        let mode = if self.shadow {
            "shadow"
        } else if advisory {
            "advisory"
        } else {
            "enforce"
        };
        let log = |outcome: &Outcome, now: i64| {
            wire(&json!({
                "mode": mode, "tool": tool, "principal": principal, "key": key,
                "args_digest": args_digest, "status": outcome.decision.unwrap_or(outcome.status),
                "reason": outcome.reason, "checks": outcome.checks, "unavailable": outcome.unavailable,
                "replayed": outcome.replayed, "at": now,
            }))
        };
        let mut inputs = None;
        for _ in 0..CLAIM_ATTEMPTS {
            let now = self.clock.now()?;
            let prior = self.ledger.latest(tool, &key)?;
            let active = prior
                .as_ref()
                .filter(|row| !options.key_lifecycle.reopens(row, now));
            if !self.shadow
                && let Some(row) = active
            {
                let outcome = self.existing(binding, &args_digest, row, owner, !advisory)?;
                self.ledger.log(&log(&outcome, now)?)?;
                return Ok(outcome);
            }
            let scope = selected(&args, &binding.quota.scope, "SCOPE_UNRESOLVED")?;
            let amount = match &binding.quota.amount {
                None => 1,
                Some(path) => resolve(&args, path)
                    .and_then(Value::as_i64)
                    .filter(|amount| *amount >= 0)
                    .ok_or_else(|| {
                        Error::new("AMOUNT_UNRESOLVED", "expected a non-negative amount")
                    })?,
            };
            let Some((facts, fact_digests, unavailable)) = &inputs else {
                inputs = Some(fetch_facts(binding, &request));
                // Read the clock and ledger again after commands that can block.
                continue;
            };
            let since = binding
                .quota
                .window_seconds
                .map_or(i64::MIN, |window| now.saturating_sub(window));
            let totals = self.ledger.totals(tool, &scope, since)?;
            let reviewed = self
                .ledger
                .review(tool, &key, &args_digest, principal, now)?;
            let approved_by = reviewed
                .as_ref()
                .and_then(|review| review.approved_by.as_deref());
            let mut input = json!({
                "tool": tool, "principal": principal, "args": args, "facts": facts,
                "unavailable": unavailable.keys().collect::<Vec<_>>(),
                "ledger": {"used": totals.used, "count": totals.count}, "now": now,
            });
            if let (Some(by), Some(fields)) = (approved_by, input.as_object_mut()) {
                fields.insert("approval".to_owned(), json!({"by": by}));
            }
            let pre = match binding.policy.checks("pre", &input) {
                Ok(pre) => pre,
                Err(error) => {
                    let outcome = Outcome::new(Status::Denied, &key, error.code);
                    self.ledger.log(&log(&outcome, now)?)?;
                    return Err(error);
                }
            };
            let unmet = pre.unmet();
            let mut outcome = if !unmet.is_empty() {
                Outcome {
                    checks: unmet,
                    ..Outcome::new(Status::Denied, &key, "CHECKS_UNMET")
                }
            } else if !pre.hold.is_empty() {
                Outcome {
                    checks: pre.hold,
                    ..Outcome::new(Status::Held, &key, "APPROVAL_REQUIRED")
                }
            } else {
                Outcome::new(Status::Allowed, &key, "CHECKS_PASSED")
            };
            outcome.unavailable.clone_from(unavailable);
            if self.shadow {
                if let Some(row) = active {
                    outcome = self.existing(binding, &args_digest, row, owner, false)?;
                    outcome.receipt = None;
                }
                outcome.decision = Some(outcome.status);
                outcome.status = Status::Shadow;
                self.ledger.log(&log(&outcome, now)?)?;
                return Ok(outcome);
            }
            if advisory || outcome.status == Status::Denied {
                self.ledger.log(&log(&outcome, now)?)?;
                return Ok(outcome);
            }
            let claim_at = self.clock.now()?;
            if approved_by.is_some()
                && reviewed
                    .as_ref()
                    .is_some_and(|review| review.expires_at <= claim_at)
            {
                continue;
            }
            let claim_since = binding
                .quota
                .window_seconds
                .map_or(i64::MIN, |window| claim_at.saturating_sub(window));
            let intent = random_token()?;
            let mut persisted_request = request.clone();
            if let Some(fields) = persisted_request.as_object_mut() {
                let execution_key = if prior.is_none() {
                    key.clone()
                } else {
                    digest("gate-execution", &json!(intent))?
                };
                fields.insert("execution_key".to_owned(), json!(execution_key));
            }
            let decision = json!({
                "principal": principal, "args_digest": args_digest, "facts": fact_digests,
                "unavailable": unavailable, "required": pre.required, "passed": pre.passed,
                "ledger": {"used": totals.used, "count": totals.count}, "approved_by": approved_by,
                "decided_at": now,
            });
            let entry = Entry {
                intent: &intent,
                tool,
                key: &key,
                args_digest: &args_digest,
                principal,
                scope: &scope,
                amount,
                now: claim_at,
                request: &encode(&persisted_request)?,
                decision: &encode(&decision)?,
            };
            if outcome.status == Status::Held {
                if let Some(challenge) = self.ledger.hold(
                    &entry,
                    prior.as_ref(),
                    claim_at.saturating_add(900),
                    &log(&outcome, now)?,
                )? {
                    outcome.challenge = Some(challenge);
                    return Ok(outcome);
                }
                continue;
            }
            match self.ledger.claim(
                &entry,
                prior.as_ref(),
                totals,
                claim_since,
                approved_by,
                &log(&outcome, now)?,
            )? {
                Claimed::Stale => {}
                Claimed::New => {
                    outcome.intent = Some(intent);
                    outcome.request = Some(persisted_request);
                    return Ok(outcome);
                }
            }
        }
        Err(Error::new(
            "LEDGER_CONTENTION",
            "running totals kept changing; nothing ran",
        ))
    }

    pub fn call(&self, tool: &str, principal: &str, args: &Value) -> Result<Outcome> {
        self.call_with_replay_isolation(tool, principal, args, false)
    }

    /// Use replay isolation when the caller identity was established by a trusted adapter.
    pub fn call_with_replay_isolation(
        &self,
        tool: &str,
        principal: &str,
        args: &Value,
        isolate_replay: bool,
    ) -> Result<Outcome> {
        let binding = self.binding(tool)?;
        if !self.shadow
            && self
                .options
                .get(tool)
                .is_some_and(|options| options.external_effect)
        {
            return Err(Error::new(
                "NO_LOCAL_EFFECT",
                "use a configured execution adapter",
            ));
        }
        let outcome = self.check(tool, principal, args, false, isolate_replay)?;
        if let (Some(intent), Some(request)) = (&outcome.intent, &outcome.request) {
            let effect = binding
                .effect
                .run_attempt(request)
                .unwrap_or(EffectReport::Unknown);
            return self.confirm(intent, effect);
        }
        Ok(outcome)
    }

    /// Settle a reservation through the configured authoritative observer.
    pub fn confirm(&self, intent: &str, effect: EffectReport) -> Result<Outcome> {
        if self.shadow {
            return Err(Error::new(
                "SHADOW_MODE",
                "shadow mode cannot settle an effect",
            ));
        }
        if !valid_token(intent) {
            return Err(Error::new(
                "INVALID_INTENT",
                "expected a gate-issued intent",
            ));
        }
        let row = self
            .ledger
            .lookup(intent)?
            .filter(|row| row.status != "released")
            .ok_or_else(|| Error::new("INVALID_INTENT", "no live or settled reservation"))?;
        if let Some(result) = &row.result {
            return Ok(Outcome {
                replayed: true,
                ..stored(result)?
            });
        }
        self.settle(self.binding(&row.tool)?, &row, effect, false)
    }

    fn existing(
        &self,
        binding: &Binding,
        args_digest: &str,
        row: &Row,
        owner: Option<&str>,
        recover: bool,
    ) -> Result<Outcome> {
        if row.args_digest != args_digest
            || owner.is_some_and(|principal| principal != row.principal)
        {
            return Ok(Outcome::new(Status::Denied, &row.key, "KEY_CONFLICT"));
        }
        if let Some(result) = &row.result {
            return Ok(Outcome {
                replayed: true,
                ..stored(result)?
            });
        }
        if row.status != PENDING && row.status != UNKNOWN {
            return Err(Error::new("LEDGER_STATE", "final action has no result"));
        }
        if recover {
            self.settle(binding, row, EffectReport::Unknown, true)
        } else {
            Ok(Outcome {
                replayed: true,
                ..Outcome::new(Status::Unknown, &row.key, "KEY_PENDING")
            })
        }
    }

    fn settle(
        &self,
        binding: &Binding,
        row: &Row,
        effect: EffectReport,
        recovered: bool,
    ) -> Result<Outcome> {
        let persist = |status: &str, outcome: Outcome| -> Result<Outcome> {
            let bytes = self
                .ledger
                .finish(&row.intent, status, &wire(&outcome)?)?
                .ok_or_else(|| {
                    Error::new("LEDGER_STATE", "attempt was released during confirmation")
                })?;
            let persisted: Outcome = stored(&bytes)?;
            Ok(Outcome {
                replayed: recovered || persisted != outcome,
                ..persisted
            })
        };
        if effect == EffectReport::NoEffect {
            return persist(
                REJECTED,
                Outcome::new(Status::Rejected, &row.key, "EFFECT_REJECTED"),
            );
        }
        let unknown = |reason: &str, checks: Vec<String>| -> Result<Outcome> {
            if let Some(result) = self.ledger.mark_unknown(&row.intent)? {
                return Ok(Outcome {
                    replayed: true,
                    ..stored(&result)?
                });
            }
            Ok(Outcome {
                checks,
                replayed: recovered,
                ..Outcome::new(Status::Unknown, &row.key, reason)
            })
        };
        let mut request = parse(&row.request)?;
        if let Some(fields) = request.as_object_mut() {
            fields
                .entry("execution_key")
                .or_insert_with(|| json!(row.key));
        }
        let decision = parse(&row.decision)?;
        let observed = match binding
            .confirm
            .read(&request)
            .and_then(|observed| normalize(&observed))
        {
            Ok(observed) if encode(&observed)?.len() <= MAX_OBSERVED_BYTES => observed,
            _ => return unknown("CONFIRM_UNAVAILABLE", Vec::new()),
        };
        let mut input = request.clone();
        if let Some(fields) = input.as_object_mut() {
            fields.insert("observed".to_owned(), observed.clone());
            if let Some(now) = decision.get("decided_at") {
                fields.insert("now".to_owned(), now.clone());
            }
        }
        let Ok(post) = binding.policy.checks("post", &input) else {
            return unknown("POSTCONDITION_ERROR", Vec::new());
        };
        let unmet = post.unmet();
        let (status, name, reason) = if unmet.is_empty() {
            (Status::Verified, VERIFIED, "OUTCOME_VERIFIED")
        } else if effect == EffectReport::Succeeded {
            (Status::Violated, VIOLATED, "POSTCONDITION_UNMET")
        } else {
            return unknown("EFFECT_UNCONFIRMED", unmet);
        };
        let execution_key = request
            .get("execution_key")
            .and_then(Value::as_str)
            .unwrap_or(&row.key);
        let receipt = sign(
            &self.receipt_signer,
            "action",
            &json!({
                "version": 1, "tool": row.tool, "key": row.key, "execution_key": execution_key,
                "decision": decision, "effect": if recovered { "recovered" } else { effect.label() },
                "observed": observed, "post": {"required": post.required, "passed": post.passed},
                "verdict": status,
            }),
        )?;
        persist(
            name,
            Outcome {
                checks: unmet,
                receipt: Some(receipt),
                ..Outcome::new(status, &row.key, reason)
            },
        )
    }

    pub fn review(&self, challenge: &str) -> Result<Value> {
        let review = self
            .ledger
            .review_by_challenge(challenge, self.clock.now()?)?
            .ok_or_else(|| {
                Error::new("APPROVAL_UNKNOWN", "no current review for this challenge")
            })?;
        Ok(json!({
            "request": parse(&review.request)?, "challenge": review.challenge,
            "expires_at": review.expires_at, "approved_by": review.approved_by,
        }))
    }

    pub fn approve(&self, tool: &str, key: &str, approval: &Envelope) -> Result<bool> {
        if self.shadow {
            return Err(Error::new(
                "SHADOW_MODE",
                "shadow mode cannot approve an effect",
            ));
        }
        self.binding(tool)?;
        let options = self
            .options
            .get(tool)
            .ok_or_else(|| Error::new("APPROVER_UNTRUSTED", "binding has no approver keys"))?;
        let claim = verify(approval, "gate-approval", &options.approver_keys)?;
        let claim: Approval = serde_json::from_value(claim)
            .map_err(|error| Error::new("APPROVAL_BINDING", error.to_string()))?;
        if claim.tool != tool
            || claim.key != key
            || !valid_token(&claim.challenge)
            || !approval.signed_by(&claim.approver)
            || !options.approver_keys.contains_key(&claim.approver)
        {
            return Err(Error::new(
                "APPROVAL_BINDING",
                "approval does not match the held request",
            ));
        }
        self.ledger.approve(
            tool,
            key,
            &claim.challenge,
            &claim.approver,
            self.clock.now()?,
        )
    }

    /// Free an UNKNOWN reservation after the operator has ruled out an effect
    /// and ensured that the executor is no longer running.
    pub fn release(&self, tool: &str, key: &str) -> Result<bool> {
        if self.shadow {
            return Err(Error::new(
                "SHADOW_MODE",
                "shadow mode cannot release an effect",
            ));
        }
        self.binding(tool)?;
        self.ledger.release(tool, key)
    }

    pub fn decision_log(&self, after: i64, limit: u32) -> Result<Value> {
        if after < 0 || !(1..=50).contains(&limit) {
            return Err(Error::new(
                "INVALID_REQUEST",
                "expected after >= 0 and limit from 1 to 50",
            ));
        }
        let decisions = self
            .ledger
            .decision_log(after, limit)?
            .into_iter()
            .map(|(id, bytes)| Ok(json!({"id": id, "decision": parse(&bytes)?})))
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({"decisions": decisions}))
    }
}

/// Authenticate an action receipt and check that it is for this tool and
/// these exact arguments. Returns the signed record.
pub fn verify_action_receipt(
    receipt: &Envelope,
    trust: &TrustKeys,
    tool: &str,
    args: &Value,
) -> Result<Value> {
    let body = verify(receipt, "action", trust)?;
    let bound = body.get("tool").and_then(Value::as_str) == Some(tool)
        && body
            .pointer("/decision/args_digest")
            .and_then(Value::as_str)
            == Some(digest("gate-args", &normalize(args)?)?.as_str());
    if !bound {
        return Err(Error::new(
            "RECEIPT_BINDING",
            "receipt is for a different tool or arguments",
        ));
    }
    Ok(body)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandFile {
    command: Vec<String>,
    timeout_ms: Option<u64>,
}

impl CommandFile {
    fn build(self) -> Result<CommandLine> {
        CommandLine::new(self.command, self.timeout_ms.map(Duration::from_millis))
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotaFile {
    #[serde(default)]
    scope: Vec<Path>,
    amount: Option<Path>,
    window_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingFile {
    tool: String,
    policy: PathBuf,
    #[serde(default)]
    facts: BTreeMap<String, CommandFile>,
    key: Vec<Path>,
    #[serde(default)]
    quota: QuotaFile,
    #[serde(default)]
    key_lifecycle: KeyLifecycle,
    #[serde(default)]
    approver_keys: TrustKeys,
    effect: Option<CommandFile>,
    confirm: CommandFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateFile {
    database: PathBuf,
    receipt_signer: Signer,
    bindings: Vec<BindingFile>,
    #[serde(default)]
    shadow: bool,
}

impl Gate {
    fn load_file(path: &FilePath) -> Result<(PathBuf, GateFile)> {
        let failed = |error: std::io::Error| Error::new("CONFIGURATION", error.to_string());
        let path = path.canonicalize().map_err(failed)?;
        let directory = path
            .parent()
            .ok_or_else(|| Error::new("CONFIGURATION", "configuration has no directory"))?;
        let file: GateFile = serde_json::from_value(parse(&fs::read(&path).map_err(failed)?)?)
            .map_err(|error| Error::new("CONFIGURATION", error.to_string()))?;
        Ok((directory.to_path_buf(), file))
    }

    pub fn test_fixtures(path: &FilePath, request: &FixtureRequest) -> Result<FixtureReport> {
        let (directory, file) = Self::load_file(path)?;
        let mut bindings = file
            .bindings
            .iter()
            .filter(|binding| binding.tool == request.tool);
        let binding = bindings
            .next()
            .ok_or_else(|| Error::new("UNKNOWN_TOOL", "no binding for this tool"))?;
        if bindings.next().is_some() {
            return Err(invalid("two bindings name the same tool"));
        }
        let policy = binding.load_policy(&directory)?;
        policy.validate_binding()?;
        policy.test_fixtures(&request.tool, &request.cases)
    }

    /// Build a gate using paths relative to the trusted configuration.
    pub fn from_file(path: &FilePath) -> Result<Self> {
        let (directory, file) = Self::load_file(path)?;
        if file.database.as_os_str().is_empty() || file.database == FilePath::new(":memory:") {
            return Err(Error::new("CONFIGURATION", "expected an on-disk database"));
        }
        let mut bindings = Vec::new();
        let mut options = BTreeMap::new();
        for binding in file.bindings {
            let policy = binding.load_policy(&directory)?;
            let mut facts: BTreeMap<String, Arc<dyn Source>> = BTreeMap::new();
            for (name, command) in binding.facts {
                facts.insert(name, Arc::new(command.build()?));
            }
            options.insert(
                binding.tool.clone(),
                BindingOptions {
                    key_lifecycle: binding.key_lifecycle,
                    approver_keys: binding.approver_keys,
                    external_effect: binding.effect.is_none(),
                },
            );
            let effect: Arc<dyn Effect> = match binding.effect {
                Some(command) => Arc::new(command.build()?),
                None => Arc::new(|_: &Value| {
                    Err(Error::new(
                        "NO_LOCAL_EFFECT",
                        "effect belongs to the adapter",
                    ))
                }),
            };
            bindings.push(Binding {
                policy,
                tool: binding.tool,
                facts,
                key: binding.key,
                quota: Quota {
                    scope: binding.quota.scope,
                    amount: binding.quota.amount,
                    window_seconds: binding.quota.window_seconds,
                },
                effect,
                confirm: Arc::new(binding.confirm.build()?),
            });
        }
        Self::with_options(
            GateConfig {
                bindings,
                ledger: Arc::new(Ledger::open(directory.join(file.database))?),
                clock: Arc::new(SystemClock),
                receipt_signer: file.receipt_signer,
            },
            options,
            file.shadow,
        )
    }
}

impl BindingFile {
    fn load_policy(&self, directory: &FilePath) -> Result<Policy> {
        let source = fs::read_to_string(directory.join(&self.policy))
            .map_err(|error| Error::new("CONFIGURATION", error.to_string()))?;
        Policy::compile(&self.tool, &source)
    }
}

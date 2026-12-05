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
pub use policy::{Checks, Policy};

use ledger::{Claimed, Entry, PENDING, Row, UNKNOWN, VERIFIED, VIOLATED};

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

/// The real action. The request carries `key`, which the effect must pass on
/// as its idempotency key.
pub trait Effect: Send + Sync {
    fn run(&self, request: &Value) -> Result<()>;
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
}

pub struct GateConfig {
    pub bindings: Vec<Binding>,
    pub ledger: Arc<Ledger>,
    pub clock: Arc<dyn Clock>,
    pub receipt_signer: Signer,
}

pub struct Gate {
    bindings: BTreeMap<String, Binding>,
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
            bindings.insert(binding.tool.clone(), binding);
        }
        Ok(Self {
            bindings,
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

    /// Check a proposed tool call and, if every required check is proven,
    /// run it once and confirm the result.
    ///
    /// `principal` is taken as given. Authenticating the caller is the job of
    /// whatever exposes the gate.
    pub fn call(&self, tool: &str, principal: &str, args: &Value) -> Result<Outcome> {
        let binding = self.binding(tool)?;
        let args = normalize(args)?;
        if !identifier(principal) || !args.is_object() {
            return Err(Error::new(
                "INVALID_REQUEST",
                "expected a principal identifier and an object of arguments",
            ));
        }
        let key = selected(&args, &binding.key, "KEY_UNRESOLVED")?;
        let args_digest = digest("gate-args", &args)?;
        let request = json!({"tool": tool, "principal": principal, "args": args, "key": key});

        // A key that is already claimed is answered from the ledger or by
        // confirmation alone. It never reads facts and never runs the effect.
        if let Some(row) = self.ledger.find(tool, &key)? {
            return self.existing(binding, &key, &args_digest, &row);
        }

        let mut facts = Map::new();
        let mut fact_digests = Map::new();
        let mut unavailable = BTreeMap::new();
        for (name, source) in &binding.facts {
            match source.read(&request).and_then(|fact| normalize(&fact)) {
                Ok(fact) => {
                    fact_digests.insert(name.clone(), Value::String(digest("gate-fact", &fact)?));
                    facts.insert(name.clone(), fact);
                }
                Err(error) => {
                    unavailable.insert(name.clone(), error.code.to_owned());
                }
            }
        }

        let scope = selected(&args, &binding.quota.scope, "SCOPE_UNRESOLVED")?;
        let amount = match &binding.quota.amount {
            None => 1,
            Some(path) => resolve(&args, path)
                .and_then(Value::as_i64)
                .filter(|amount| *amount >= 0)
                .ok_or_else(|| {
                    Error::new("AMOUNT_UNRESOLVED", "arguments lack a non-negative amount")
                })?,
        };

        for _ in 0..CLAIM_ATTEMPTS {
            let now = self.clock.now()?;
            let since = binding
                .quota
                .window_seconds
                .map_or(i64::MIN, |window| now.saturating_sub(window));
            let totals = self.ledger.totals(tool, &scope, since)?;
            let approved_by = self.ledger.approval(tool, &key, &args_digest)?;
            let mut input = json!({
                "tool": tool,
                "principal": principal,
                "args": args,
                "facts": facts,
                "unavailable": unavailable.keys().collect::<Vec<_>>(),
                "ledger": {"used": totals.used, "count": totals.count},
                "now": now,
            });
            // `approval` is absent, not null, until someone approves: in Rego
            // `not input.approval` is false for a null value.
            if let (Some(by), Some(fields)) = (&approved_by, input.as_object_mut()) {
                fields.insert("approval".to_owned(), json!({"by": by}));
            }
            let pre = binding.policy.checks("pre", &input)?;
            let unmet = pre.unmet();
            if !unmet.is_empty() {
                return Ok(Outcome {
                    status: Status::Denied,
                    key,
                    reason: "CHECKS_UNMET".to_owned(),
                    checks: unmet,
                    unavailable,
                    receipt: None,
                    replayed: false,
                });
            }
            if !pre.hold.is_empty() {
                self.ledger.hold(tool, &key, &args_digest, principal, now)?;
                return Ok(Outcome {
                    status: Status::Held,
                    key,
                    reason: "APPROVAL_REQUIRED".to_owned(),
                    checks: pre.hold,
                    unavailable,
                    receipt: None,
                    replayed: false,
                });
            }
            let decision = json!({
                "principal": principal,
                "args_digest": args_digest,
                "facts": fact_digests,
                "unavailable": unavailable,
                "required": pre.required,
                "passed": pre.passed,
                "ledger": {"used": totals.used, "count": totals.count},
                "approved_by": approved_by,
                "decided_at": now,
            });
            let entry = Entry {
                tool,
                key: &key,
                args_digest: &args_digest,
                principal,
                scope: &scope,
                amount,
                now,
                request: &encode(&request)?,
                decision: &encode(&decision)?,
            };
            match self.ledger.claim(&entry, totals, since)? {
                Claimed::Stale => {}
                Claimed::Existing(row) => {
                    return self.existing(binding, &key, &args_digest, &row);
                }
                Claimed::New => {
                    let effect = binding.effect.run(&request);
                    let label = if effect.is_ok() { "ok" } else { "error" };
                    return self.settle(binding, &key, &request, &decision, label);
                }
            }
        }
        Err(Error::new(
            "LEDGER_CONTENTION",
            "running totals kept changing; nothing ran",
        ))
    }

    /// Answer a call whose key is already claimed.
    fn existing(
        &self,
        binding: &Binding,
        key: &str,
        args_digest: &str,
        row: &Row,
    ) -> Result<Outcome> {
        if row.args_digest != args_digest {
            return Ok(Outcome {
                status: Status::Denied,
                key: key.to_owned(),
                reason: "KEY_CONFLICT".to_owned(),
                checks: Vec::new(),
                unavailable: BTreeMap::new(),
                receipt: None,
                replayed: false,
            });
        }
        if let Some(result) = &row.result {
            let mut outcome: Outcome = stored(result)?;
            outcome.replayed = true;
            return Ok(outcome);
        }
        if row.status != PENDING && row.status != UNKNOWN {
            return Err(Error::new("LEDGER_STATE", "final action has no result"));
        }
        let request = parse(&row.request)?;
        let decision = parse(&row.decision)?;
        self.settle(binding, key, &request, &decision, "recovered")
    }

    /// Read back what happened and record the result.
    ///
    /// `effect` is `ok` or `error` for the call that ran the effect, and
    /// `recovered` for a later call that only looks. Only the call that saw
    /// the effect succeed may report a violation: for anyone else an unmet
    /// postcondition may just mean the effect has not landed.
    fn settle(
        &self,
        binding: &Binding,
        key: &str,
        request: &Value,
        decision: &Value,
        effect: &str,
    ) -> Result<Outcome> {
        let tool = binding.tool.as_str();
        let unknown = |reason: &str, checks: Vec<String>| -> Result<Outcome> {
            self.ledger.mark_unknown(tool, key)?;
            Ok(Outcome {
                status: Status::Unknown,
                key: key.to_owned(),
                reason: reason.to_owned(),
                checks,
                unavailable: BTreeMap::new(),
                receipt: None,
                replayed: effect == "recovered",
            })
        };
        let observed = match binding
            .confirm
            .read(request)
            .and_then(|observed| normalize(&observed))
        {
            Ok(observed) if encode(&observed)?.len() <= MAX_OBSERVED_BYTES => observed,
            _ => return unknown("CONFIRM_UNAVAILABLE", Vec::new()),
        };
        let mut input = request.clone();
        if let Some(fields) = input.as_object_mut() {
            fields.insert("observed".to_owned(), observed.clone());
        }
        let Ok(post) = binding.policy.checks("post", &input) else {
            return unknown("POSTCONDITION_ERROR", Vec::new());
        };
        let unmet = post.unmet();
        let (status, name, verdict, reason) = match (unmet.is_empty(), effect) {
            (true, _) => (Status::Verified, VERIFIED, "VERIFIED", "OUTCOME_VERIFIED"),
            (false, "ok") => (
                Status::Violated,
                VIOLATED,
                "VIOLATED",
                "POSTCONDITION_UNMET",
            ),
            (false, _) => return unknown("EFFECT_UNCONFIRMED", unmet),
        };
        let receipt = sign(
            &self.receipt_signer,
            "action",
            &json!({
                "version": 1,
                "tool": tool,
                "key": key,
                "decision": decision,
                "effect": effect,
                "observed": observed,
                "post": {"required": post.required, "passed": post.passed},
                "verdict": verdict,
            }),
        )?;
        let outcome = Outcome {
            status,
            key: key.to_owned(),
            reason: reason.to_owned(),
            checks: unmet,
            unavailable: BTreeMap::new(),
            receipt: Some(receipt),
            replayed: false,
        };
        // Another call may have settled this key first. Its result stands.
        let persisted: Outcome = stored(&self.ledger.finish(tool, key, name, &wire(&outcome)?)?)?;
        Ok(Outcome {
            replayed: persisted != outcome || effect == "recovered",
            ..persisted
        })
    }

    /// Approve the request currently held for `key`. The policy sees the
    /// approver as `input.approval.by` on the next call with the same arguments.
    pub fn approve(&self, tool: &str, key: &str, approver: &str) -> Result<bool> {
        self.binding(tool)?;
        if !identifier(approver) {
            return Err(Error::new(
                "INVALID_REQUEST",
                "expected an approver identifier",
            ));
        }
        self.ledger.approve(tool, key, approver, self.clock.now()?)
    }

    /// Free a key stuck in UNKNOWN once an operator has established that the
    /// effect did not happen. Releasing a key whose effect did happen allows a
    /// duplicate, so the gate never does this on its own.
    pub fn release(&self, tool: &str, key: &str) -> Result<bool> {
        self.binding(tool)?;
        self.ledger.release(tool, key)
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
    effect: CommandFile,
    confirm: CommandFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateFile {
    database: PathBuf,
    receipt_signer: Signer,
    bindings: Vec<BindingFile>,
}

impl Gate {
    /// Build a gate from a JSON file whose bindings run local commands.
    /// Relative paths are resolved against the file's directory.
    pub fn from_file(path: &FilePath) -> Result<Self> {
        let failed = |error: std::io::Error| Error::new("CONFIGURATION", error.to_string());
        let path = path.canonicalize().map_err(failed)?;
        let directory = path
            .parent()
            .ok_or_else(|| Error::new("CONFIGURATION", "configuration has no directory"))?;
        let file: GateFile = serde_json::from_value(parse(&fs::read(&path).map_err(failed)?)?)
            .map_err(|error| Error::new("CONFIGURATION", error.to_string()))?;
        if file.database.as_os_str().is_empty() || file.database == FilePath::new(":memory:") {
            return Err(Error::new("CONFIGURATION", "expected an on-disk database"));
        }
        let mut bindings = Vec::new();
        for binding in file.bindings {
            let source = fs::read_to_string(directory.join(&binding.policy)).map_err(failed)?;
            let mut facts: BTreeMap<String, Arc<dyn Source>> = BTreeMap::new();
            for (name, command) in binding.facts {
                facts.insert(name, Arc::new(command.build()?));
            }
            bindings.push(Binding {
                policy: Policy::compile(&binding.tool, &source)?,
                tool: binding.tool,
                facts,
                key: binding.key,
                quota: Quota {
                    scope: binding.quota.scope,
                    amount: binding.quota.amount,
                    window_seconds: binding.quota.window_seconds,
                },
                effect: Arc::new(binding.effect.build()?),
                confirm: Arc::new(binding.confirm.build()?),
            });
        }
        Self::new(GateConfig {
            bindings,
            ledger: Arc::new(Ledger::open(directory.join(file.database))?),
            clock: Arc::new(SystemClock),
            receipt_signer: file.receipt_signer,
        })
    }
}

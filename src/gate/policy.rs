//! User-written Rego evaluated in process. A policy proves named checks.

use std::collections::BTreeSet;

use regorus::languages::rego::compiler::Compiler;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

use crate::canonical::{encode, parse};
use crate::{Error, Result, identifier};

const MAX_CHECKS: usize = 128;
const MAX_FIXTURES: usize = 128;
const PRE: &str = "data.gate.pre";
const POST: &str = "data.gate.post";
const HASH_BUILTINS: [(&str, usize); 2] = [("crypto.sha256", 1), ("crypto.sha512", 1)];

/// A compiled Rego module in package `gate` that defines `pre` and `post`.
#[derive(Clone)]
pub struct Policy {
    engine: regorus::Engine,
}

/// The checks a rule requires, the ones it proved, and any holds it raised.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Checks {
    pub required: Vec<String>,
    pub passed: BTreeSet<String>,
    pub hold: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRequest {
    pub tool: String,
    pub cases: Vec<Fixture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    name: String,
    #[serde(default)]
    rule: FixtureRule,
    input: Value,
    expected: FixtureStatus,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FixtureRule {
    #[default]
    Pre,
    Post,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum FixtureStatus {
    Allowed,
    Denied,
    Held,
    Verified,
    Violated,
}

#[derive(Serialize)]
pub struct FixtureReport {
    pub passed: bool,
    cases: Vec<FixtureResult>,
}

#[derive(Serialize)]
struct FixtureResult {
    name: String,
    expected: FixtureStatus,
    actual: FixtureStatus,
    checks: Vec<String>,
    passed: bool,
}

impl Checks {
    /// Required checks that were not proven, in the order the policy lists them.
    pub fn unmet(&self) -> Vec<String> {
        self.required
            .iter()
            .filter(|name| !self.passed.contains(*name))
            .cloned()
            .collect()
    }
}

fn runtime(cause: impl std::fmt::Display) -> Error {
    Error::new("POLICY_RUNTIME", cause.to_string())
}

fn malformed(detail: &str) -> Error {
    Error::new("POLICY_RESULT", detail)
}

fn invalid(cause: impl std::fmt::Display) -> Error {
    Error::new("INVALID_POLICY", cause.to_string())
}

fn add_digest<D: Digest>(engine: &mut regorus::Engine, name: &str) -> Result<()> {
    engine
        .add_extension(
            name.to_owned(),
            1,
            Box::new(|args| {
                let [input] = args.as_slice() else {
                    return Ok(regorus::Value::Undefined);
                };
                let input = input.as_string()?;
                Ok(regorus::Value::from(hex::encode(D::digest(
                    input.as_bytes(),
                ))))
            }),
        )
        .map_err(invalid)
}

fn names(value: Option<&Value>, field: &str, optional: bool) -> Result<Vec<String>> {
    let Some(value) = value else {
        return if optional {
            Ok(Vec::new())
        } else {
            Err(malformed(&format!("policy result has no `{field}`")))
        };
    };
    let items = value
        .as_array()
        .filter(|items| items.len() <= MAX_CHECKS)
        .ok_or_else(|| malformed(&format!("`{field}` must be a bounded list")))?;
    let mut seen = BTreeSet::new();
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|name| identifier(name) && seen.insert(*name))
                .map(str::to_owned)
                .ok_or_else(|| malformed(&format!("`{field}` must hold unique check names")))
        })
        .collect()
}

impl Policy {
    /// Parse Rego source for evaluation. Gate bindings also validate both entrypoints.
    pub fn compile(name: &str, source: &str) -> Result<Self> {
        let mut engine = regorus::Engine::new();
        let package = engine
            .add_policy(name.to_owned(), source.to_owned())
            .map_err(invalid)?;
        if package != "data.gate" {
            return Err(invalid("policy must declare package gate"));
        }
        add_digest::<Sha256>(&mut engine, "crypto.sha256")?;
        add_digest::<Sha512>(&mut engine, "crypto.sha512")?;
        Ok(Self { engine })
    }

    /// Resolve entrypoints and compile their dependencies without evaluating any input.
    pub fn validate_binding(&self) -> Result<()> {
        let mut engine = self.engine.clone();
        let compiled = engine
            .compile_with_entrypoint(&PRE.into())
            .map_err(|error| invalid(format!("{PRE}: {error}")))?;
        engine
            .compile_with_entrypoint(&POST.into())
            .map_err(|error| invalid(format!("{POST}: {error}")))?;
        // Use the bytecode compiler for static call resolution. Evaluation
        // still uses the established interpreter, including the hash extensions.
        Compiler::compile_from_policy_with_host_await(&compiled, &[PRE, POST], &HASH_BUILTINS)
            .map_err(invalid)?;
        Ok(())
    }

    /// Evaluate `data.gate.<rule>` and return its value, or `None` if undefined.
    pub fn evaluate(&self, rule: &str, input: &Value) -> Result<Option<Value>> {
        let document = String::from_utf8(encode(input)?).map_err(runtime)?;
        let mut engine = self.engine.clone();
        engine.set_input(regorus::Value::from_json_str(&document).map_err(runtime)?);
        let now_ns = input
            .get("now")
            .and_then(Value::as_i64)
            .and_then(|seconds| seconds.checked_mul(1_000_000_000));
        // Use the same trusted sample as input.now. A phase without a clock
        // sample has no time.now_ns value.
        engine
            .add_extension(
                "time.now_ns".to_owned(),
                0,
                Box::new(move |_| {
                    Ok(now_ns.map_or(regorus::Value::Undefined, regorus::Value::from))
                }),
            )
            .map_err(runtime)?;
        let value = engine
            .eval_rule(format!("data.gate.{rule}"))
            .map_err(runtime)?;
        if value == regorus::Value::Undefined {
            return Ok(None);
        }
        parse(value.to_json_str().map_err(runtime)?.as_bytes()).map(Some)
    }

    /// Evaluate a rule that must return `{required, passed, hold?}`.
    ///
    /// A policy with no required checks cannot allow anything, so an empty or
    /// missing `required` list is an error. Names in `passed` that are not
    /// required are ignored.
    pub fn checks(&self, rule: &str, input: &Value) -> Result<Checks> {
        let value = self
            .evaluate(rule, input)?
            .ok_or_else(|| malformed(&format!("policy does not define `{rule}`")))?;
        let fields = value
            .as_object()
            .ok_or_else(|| malformed("policy result must be an object"))?;
        let required = names(fields.get("required"), "required", false)?;
        if required.is_empty() {
            return Err(malformed("policy requires no checks"));
        }
        Ok(Checks {
            required,
            passed: names(fields.get("passed"), "passed", false)?
                .into_iter()
                .collect(),
            hold: names(fields.get("hold"), "hold", true)?,
        })
    }

    /// Evaluate named fixture cases against this binding's policy.
    pub fn test_fixtures(&self, tool: &str, cases: &[Fixture]) -> Result<FixtureReport> {
        if cases.is_empty() || cases.len() > MAX_FIXTURES {
            return Err(Error::new(
                "INVALID_FIXTURE",
                "expected between 1 and 128 fixture cases",
            ));
        }
        let mut names = BTreeSet::new();
        let mut results = Vec::new();
        for case in cases {
            let mut input = case.input.clone();
            let fields = input
                .as_object_mut()
                .ok_or_else(|| Error::new("INVALID_FIXTURE", "fixture input must be an object"))?;
            if case.name.trim().is_empty() || !names.insert(&case.name) {
                return Err(Error::new(
                    "INVALID_FIXTURE",
                    "fixture names must be unique",
                ));
            }
            match fields.get("tool") {
                None => {
                    fields.insert("tool".to_owned(), Value::String(tool.to_owned()));
                }
                Some(value) if value.as_str() == Some(tool) => {}
                Some(_) => {
                    return Err(Error::new(
                        "INVALID_FIXTURE",
                        "fixture uses a different tool",
                    ));
                }
            }
            let rule = match case.rule {
                FixtureRule::Pre => "pre",
                FixtureRule::Post => "post",
            };
            let checks = self
                .checks(rule, &input)
                .map_err(|error| Error::new(error.code, format!("{}: {error}", case.name)))?;
            let unmet = checks.unmet();
            let (actual, checks) = match case.rule {
                FixtureRule::Pre if !unmet.is_empty() => (FixtureStatus::Denied, unmet),
                FixtureRule::Pre if !checks.hold.is_empty() => (FixtureStatus::Held, checks.hold),
                FixtureRule::Pre => (FixtureStatus::Allowed, Vec::new()),
                FixtureRule::Post if !unmet.is_empty() => (FixtureStatus::Violated, unmet),
                FixtureRule::Post => (FixtureStatus::Verified, Vec::new()),
            };
            results.push(FixtureResult {
                name: case.name.clone(),
                expected: case.expected,
                actual,
                checks,
                passed: actual == case.expected,
            });
        }
        Ok(FixtureReport {
            passed: results.iter().all(|case| case.passed),
            cases: results,
        })
    }
}

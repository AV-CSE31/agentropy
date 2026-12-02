//! User-written Rego evaluated in process. A policy proves named checks.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::canonical::{encode, parse};
use crate::{Error, Result, identifier};

const MAX_CHECKS: usize = 128;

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
    /// Compile Rego source. Syntax errors surface here, before any call.
    pub fn compile(name: &str, source: &str) -> Result<Self> {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy(name.to_owned(), source.to_owned())
            .map_err(|error| Error::new("INVALID_POLICY", error.to_string()))?;
        Ok(Self { engine })
    }

    /// Evaluate `data.gate.<rule>` and return its value, or `None` if undefined.
    pub fn evaluate(&self, rule: &str, input: &Value) -> Result<Option<Value>> {
        let document = String::from_utf8(encode(input)?).map_err(runtime)?;
        let mut engine = self.engine.clone();
        engine.set_input(regorus::Value::from_json_str(&document).map_err(runtime)?);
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
}

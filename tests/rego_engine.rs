//! The embedded Rego interpreter must agree with OPA on recorded evaluations.
//!
//! `comparisons/rego-engine/cases.jsonl` was recorded from OPA 1.23.0.
//! `comparisons/rego-engine/check.py` re-checks the record against an OPA binary.

use agentropy::gate::Policy;
use agentropy::{Error, Result};
use serde_json::Value;

const CASES: &str = include_str!("../comparisons/rego-engine/cases.jsonl");
const PAYMENTS: &str = include_str!("../comparisons/rego-engine/pay_invoice.rego");
const DEPLOYS: &str = include_str!("../comparisons/rego-engine/deploy.rego");

fn test_error(error: impl std::fmt::Display) -> Error {
    Error::new("TEST_ERROR", error.to_string())
}

/// Both engines print sets as lists, so lists are compared without order.
fn unordered(value: &Value) -> Value {
    match value {
        Value::Array(items) => {
            let mut items: Vec<Value> = items.iter().map(unordered).collect();
            items.sort_by_key(Value::to_string);
            Value::Array(items)
        }
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, item)| (name.clone(), unordered(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[test]
fn interpreter_matches_the_recorded_opa_results() -> Result<()> {
    let payments = Policy::compile("pay_invoice", PAYMENTS)?;
    let deploys = Policy::compile("deploy", DEPLOYS)?;
    let mut checked = 0_usize;
    for line in CASES.lines().filter(|line| !line.is_empty()) {
        let case: Value = serde_json::from_str(line).map_err(test_error)?;
        let text = |name: &str| case.get(name).and_then(Value::as_str).unwrap_or("");
        let policy = match text("tool") {
            "pay_invoice" => &payments,
            "deploy" => &deploys,
            other => return Err(test_error(format!("unknown tool {other}"))),
        };
        let input = case.get("input").ok_or_else(|| test_error("no input"))?;
        let expected = case
            .get("expected")
            .ok_or_else(|| test_error("no expected"))?;
        let observed = policy
            .evaluate(text("rule"), input)?
            .ok_or_else(|| test_error("rule is undefined"))?;
        assert_eq!(unordered(&observed), unordered(expected), "{line}");
        checked = checked.saturating_add(1);
    }
    assert_eq!(checked, 25);
    Ok(())
}

/// The interpreter is exact for 64-bit integers and silently approximate
/// beyond them. The gate therefore rejects larger numbers before a policy
/// sees them; `a_fact_outside_the_exact_number_range_is_unavailable` in
/// `tests/gate.rs` covers that boundary.
#[test]
fn interpreter_arithmetic_is_exact_within_64_bits() -> Result<()> {
    let policy = Policy::compile(
        "numbers",
        "package gate\nimport rego.v1\nequal if input.a == input.b\nnext if input.a + 1 == input.b\nsum := input.a + input.b",
    )?;
    let near_limit =
        serde_json::json!({"a": 9_007_199_254_740_992_i64, "b": 9_007_199_254_740_993_i64});
    assert_eq!(policy.evaluate("equal", &near_limit)?, None);
    assert_eq!(
        policy.evaluate("next", &near_limit)?,
        Some(Value::Bool(true))
    );
    let largest = serde_json::json!({"a": i64::MAX, "b": i64::MAX});
    assert_eq!(policy.evaluate("equal", &largest)?, Some(Value::Bool(true)));
    // A sum past the signed range is not returned as a wrong number: the
    // result fails the gate's own number rules and the evaluation errors.
    assert!(policy.evaluate("sum", &largest).is_err());
    Ok(())
}

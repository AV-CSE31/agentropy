//! The embedded Rego interpreter must agree with OPA on recorded evaluations.
//!
//! `comparisons/rego-engine/cases.jsonl` was recorded from OPA 1.23.0.
//! `comparisons/rego-engine/check.py` re-checks the record against an OPA binary.

use agentropy::gate::Policy;
use agentropy::{Error, Result, Signer};
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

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

#[test]
fn binding_rejects_missing_rules_and_unsupported_calls_at_load() -> Result<()> {
    let missing = Policy::compile("missing-post", "package gate\npre := true")?;
    assert_eq!(
        missing.validate_binding().err().map(|error| error.code),
        Some("INVALID_POLICY")
    );
    let unsupported = Policy::compile(
        "unsupported",
        r#"package gate
import rego.v1
pre := {"required": ["x"], "passed": valid}
post := {"required": ["x"], "passed": []}
valid contains "x" if {
    input.args.read_remote
    http.send({"url": input.args.url})
}"#,
    )?;
    let error = unsupported
        .validate_binding()
        .err()
        .ok_or_else(|| test_error("unsupported builtin was accepted"))?;
    assert_eq!(error.code, "INVALID_POLICY");
    assert!(error.to_string().contains("http.send"));
    Ok(())
}

#[test]
fn binding_supports_regex_glob_hashes_and_trusted_time() -> Result<()> {
    let policy = Policy::compile(
        "builtins",
        r#"package gate
import rego.v1
pre := {"required": ["format", "digest", "recent"], "passed": passed}
post := {"required": ["observed"], "passed": []}
passed contains "format" if {
    regex.match("^build-[0-9]+$", input.args.name)
    glob.match("prod.*", ["."], input.args.target)
}
passed contains "digest" if {
    crypto.sha256(input.args.text) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    startswith(crypto.sha512(input.args.text), "ddaf35a193617aba")
}
passed contains "recent" if {
    created := time.parse_rfc3339_ns(input.facts.created_at)
    time.now_ns() - created == time.parse_duration_ns("1s")
}"#,
    )?;
    policy.validate_binding()?;
    let inputs = serde_json::json!({
        "args": {"name": "build-42", "target": "prod.app", "text": "abc"},
        "facts": {"created_at": "2020-01-01T00:00:00Z"},
        "now": 1_577_836_801_i64
    });
    assert!(policy.checks("pre", &inputs)?.unmet().is_empty());
    Ok(())
}

#[test]
fn gate_test_uses_fixture_facts_without_opening_the_ledger() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let config = directory.path().join("gate.json");
    let database = directory.path().join("gate.sqlite");
    std::fs::write(
        directory.path().join("policy.rego"),
        r#"package gate
import rego.v1
pre := {"required": ["safe"], "passed": proven}
post := {"required": ["seen"], "passed": seen}
proven contains "safe" if input.facts.safe == true
seen contains "seen" if input.observed == true"#,
    )
    .map_err(test_error)?;
    let missing_command = json!({"command": ["fixture-tools-must-not-run"]});
    let config_json = json!({
        "database": "gate.sqlite",
        "receipt_signer": Signer::generate("fixture")?,
        "bindings": [{
            "tool": "demo",
            "policy": "policy.rego",
            "key": [["key"]],
            "facts": {"safe": missing_command},
            "effect": missing_command,
            "confirm": missing_command
        }]
    });
    std::fs::write(&config, config_json.to_string()).map_err(test_error)?;
    let run = |expected: &str| -> Result<_> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_agentropy"))
            .args(["gate-test", "--config"])
            .arg(&config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(test_error)?;
        let input = json!({"tool": "demo", "cases": [
            {"name": "missing fact", "input": {"facts": {}}, "expected": "DENIED"},
            {"name": "available fact", "input": {"facts": {"safe": true}}, "expected": expected},
            {"name": "observed", "rule": "post", "input": {"observed": true}, "expected": "VERIFIED"}
        ]});
        child
            .stdin
            .take()
            .ok_or_else(|| test_error("fixture CLI did not open stdin"))?
            .write_all(input.to_string().as_bytes())
            .map_err(test_error)?;
        child.wait_with_output().map_err(test_error)
    };
    let passing = run("ALLOWED")?;
    assert!(passing.status.success());
    let failing = run("DENIED")?;
    assert_eq!(failing.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&failing.stdout).map_err(test_error)?;
    assert_eq!(report.get("passed"), Some(&Value::Bool(false)));
    assert_eq!(report.pointer("/cases/1/actual"), Some(&json!("ALLOWED")));
    assert!(!database.exists());
    Ok(())
}

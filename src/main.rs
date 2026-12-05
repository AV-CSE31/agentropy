#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use agentropy::gate::{EffectReport, FixtureRequest, Gate, sign_approval, verify_action_receipt};
use agentropy::protocol::VerificationRequest;
use agentropy::{
    Envelope, Error, Kernel, KernelConfig, MockRail, Result, Signer, SqliteStore, SystemClock,
    TrustKeys, canonical, issue_evidence, verify_receipt,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

const MAX_INPUT_READ: u64 = 1_048_577;
const HELP: &str = "Agentropy correctness contracts\n\nUsage: agentropy <command> [--config PATH]\n\nPermit protocol: keygen, evidence, authorize, execute, revoke, verify\nAction gate:     gate, gate-check, gate-confirm, gate-approve, gate-sign-approval,\ngate-review, gate-release, gate-verify, gate-decision-log, gate-test, gate-validate\n\nCommands accept one JSON object on stdin and print one JSON object.\nCommands that execute or load a configured binding require a trusted config file.\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRequest {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRequest {
    signer: Signer,
    action: Value,
    snapshot: Value,
    name: String,
    claims: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationRequest {
    action: Value,
    #[serde(default)]
    evidence: Vec<Envelope>,
    ttl_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionRequest {
    action: Value,
    permit: Envelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationRequest {
    permit: Envelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateRequest {
    tool: String,
    principal: String,
    args: Value,
    #[serde(default)]
    isolate_replay: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateCheck {
    tool: String,
    principal: String,
    args: Value,
    #[serde(default)]
    advisory: bool,
    #[serde(default)]
    isolate_replay: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateConfirmation {
    intent: String,
    effect: EffectReport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateApprovalSigning {
    signer: Signer,
    tool: String,
    key: String,
    challenge: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateReview {
    challenge: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateDecisionLog {
    #[serde(default)]
    after: i64,
    #[serde(default = "default_log_limit")]
    limit: u32,
}

fn default_log_limit() -> u32 {
    25
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateApproval {
    tool: String,
    key: String,
    approval: Envelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateRelease {
    tool: String,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateVerification {
    receipt: Envelope,
    receipt_keys: TrustKeys,
    tool: String,
    args: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceConfig {
    audience: String,
    authority: Signer,
    receipt_signer: Signer,
    #[serde(default)]
    evidence_keys: TrustKeys,
    snapshot: Value,
    database: PathBuf,
    mock_outcome: Value,
}

fn read_json(reader: impl Read) -> Result<Value> {
    let mut body = Vec::new();
    reader
        .take(MAX_INPUT_READ)
        .read_to_end(&mut body)
        .map_err(|error| Error::new("INPUT_IO", error.to_string()))?;
    canonical::parse(&body)
}

fn deserialize<T: DeserializeOwned>(input: Value, code: &'static str) -> Result<T> {
    serde_json::from_value(input).map_err(|error| Error::new(code, error.to_string()))
}

fn output<T: Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|error| Error::new("OUTPUT", error.to_string()))
}

fn configured_path(args: &[OsString]) -> Result<&Path> {
    match args {
        [flag, path] if flag == "--config" && !path.is_empty() => Ok(Path::new(path)),
        _ => Err(Error::new("USAGE", "expected --config PATH")),
    }
}

fn read_config(path: &Path) -> Result<ServiceConfig> {
    let file = File::open(path).map_err(|error| Error::new("CONFIGURATION", error.to_string()))?;
    deserialize(read_json(file)?, "CONFIGURATION")
}

fn kernel(config_path: &Path) -> Result<Kernel> {
    let path = config_path
        .canonicalize()
        .map_err(|error| Error::new("CONFIGURATION", error.to_string()))?;
    let config = read_config(&path)?;
    if !config.snapshot.is_object()
        || config.database.as_os_str().is_empty()
        || config.database == Path::new(":memory:")
    {
        return Err(Error::new(
            "CONFIGURATION",
            "expected a snapshot object and an on-disk database",
        ));
    }
    let database = if config.database.is_absolute() {
        config.database
    } else {
        path.parent()
            .ok_or_else(|| Error::new("CONFIGURATION", "configuration has no parent directory"))?
            .join(config.database)
    };
    Kernel::new(KernelConfig {
        audience: config.audience,
        authority: config.authority,
        receipt_signer: config.receipt_signer,
        evidence_keys: config.evidence_keys,
        clock: Arc::new(SystemClock),
        state_provider: Arc::new(move |_: &Value| Ok(read_config(&path)?.snapshot)),
        store: Arc::new(SqliteStore::open(&database)?),
        rail: Arc::new(MockRail::open(&database, config.mock_outcome)?),
    })
}

fn command(name: &str, args: &[OsString], input: Value) -> Result<Value> {
    match name {
        "keygen" if args.is_empty() => {
            let request: KeyRequest = deserialize(input, "INVALID_REQUEST")?;
            output(&Signer::generate(&request.id)?)
        }
        "evidence" if args.is_empty() => {
            let request: EvidenceRequest = deserialize(input, "INVALID_REQUEST")?;
            output(&issue_evidence(
                &request.signer,
                &request.action,
                &request.snapshot,
                &request.name,
                &request.claims,
            )?)
        }
        "authorize" => {
            let request: AuthorizationRequest = deserialize(input, "INVALID_REQUEST")?;
            output(&kernel(configured_path(args)?)?.authorize(
                &request.action,
                &request.evidence,
                request.ttl_seconds,
            )?)
        }
        "execute" => {
            let request: ExecutionRequest = deserialize(input, "INVALID_REQUEST")?;
            output(&kernel(configured_path(args)?)?.execute(&request.action, &request.permit)?)
        }
        "revoke" => {
            let request: RevocationRequest = deserialize(input, "INVALID_REQUEST")?;
            let revoked = kernel(configured_path(args)?)?.revoke(&request.permit)?;
            Ok(json!({"revoked": revoked}))
        }
        "gate" => {
            let request: GateRequest = deserialize(input, "INVALID_REQUEST")?;
            output(
                &Gate::from_file(configured_path(args)?)?.call_with_replay_isolation(
                    &request.tool,
                    &request.principal,
                    &request.args,
                    request.isolate_replay,
                )?,
            )
        }
        "gate-check" => {
            let request: GateCheck = deserialize(input, "INVALID_REQUEST")?;
            output(&Gate::from_file(configured_path(args)?)?.check(
                &request.tool,
                &request.principal,
                &request.args,
                request.advisory,
                request.isolate_replay,
            )?)
        }
        "gate-confirm" => {
            let request: GateConfirmation = deserialize(input, "INVALID_REQUEST")?;
            output(
                &Gate::from_file(configured_path(args)?)?
                    .confirm(&request.intent, request.effect)?,
            )
        }
        "gate-sign-approval" if args.is_empty() => {
            let request: GateApprovalSigning = deserialize(input, "INVALID_REQUEST")?;
            output(&sign_approval(
                &request.signer,
                &request.tool,
                &request.key,
                &request.challenge,
            )?)
        }
        "gate-review" => {
            let request: GateReview = deserialize(input, "INVALID_REQUEST")?;
            Gate::from_file(configured_path(args)?)?.review(&request.challenge)
        }
        "gate-decision-log" => {
            let request: GateDecisionLog = deserialize(input, "INVALID_REQUEST")?;
            Gate::from_file(configured_path(args)?)?.decision_log(request.after, request.limit)
        }
        "gate-validate" => {
            Gate::from_file(configured_path(args)?)?;
            Ok(json!({"valid": true}))
        }
        "gate-test" => {
            let request: FixtureRequest = deserialize(input, "INVALID_REQUEST")?;
            output(&Gate::test_fixtures(configured_path(args)?, &request)?)
        }
        "gate-approve" => {
            let request: GateApproval = deserialize(input, "INVALID_REQUEST")?;
            let approved = Gate::from_file(configured_path(args)?)?.approve(
                &request.tool,
                &request.key,
                &request.approval,
            )?;
            Ok(json!({"approved": approved}))
        }
        "gate-release" => {
            let request: GateRelease = deserialize(input, "INVALID_REQUEST")?;
            let released =
                Gate::from_file(configured_path(args)?)?.release(&request.tool, &request.key)?;
            Ok(json!({"released": released}))
        }
        "gate-verify" if args.is_empty() => {
            let request: GateVerification = deserialize(input, "INVALID_REQUEST")?;
            verify_action_receipt(
                &request.receipt,
                &request.receipt_keys,
                &request.tool,
                &request.args,
            )
        }
        "verify" if args.is_empty() => {
            let request: VerificationRequest = deserialize(input, "INVALID_REQUEST")?;
            output(&verify_receipt(&request)?)
        }
        _ => Err(Error::new(
            "USAGE",
            "see agentropy --help for supported commands",
        )),
    }
}

fn write_bytes(bytes: &[u8]) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|error| Error::new("OUTPUT_IO", error.to_string()))
}

fn run() -> Result<ExitCode> {
    let mut args = env::args_os().skip(1);
    let Some(operation) = args.next() else {
        return write_bytes(HELP.as_bytes()).map(|()| ExitCode::SUCCESS);
    };
    let operation = operation
        .to_str()
        .ok_or_else(|| Error::new("USAGE", "command must be UTF-8"))?;
    let args: Vec<_> = args.collect();
    if args.is_empty() && matches!(operation, "--help" | "-h") {
        return write_bytes(HELP.as_bytes()).map(|()| ExitCode::SUCCESS);
    }
    if args.is_empty() && matches!(operation, "--version" | "-V") {
        return write_bytes(concat!("agentropy ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())
            .map(|()| ExitCode::SUCCESS);
    }
    let input = read_json(io::stdin().lock())?;
    let result = command(operation, &args, input)?;
    let failed_fixtures =
        operation == "gate-test" && result.get("passed") == Some(&Value::Bool(false));
    let mut bytes = canonical::encode(&result)?;
    bytes.push(b'\n');
    write_bytes(&bytes)?;
    Ok(if failed_fixtures {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(status) => status,
        Err(error) => {
            let wire = json!({"error": {"code": error.code, "message": error.to_string()}});
            let _ = write_bytes(format!("{wire}\n").as_bytes());
            ExitCode::FAILURE
        }
    }
}

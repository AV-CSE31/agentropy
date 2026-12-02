use std::fs;
use std::path::Path;
use std::process::{Command, exit};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use agentropy::canonical::digest;
use agentropy::signing::sign;
use agentropy::{
    Claim, Clock, Envelope, Error, ExecutionStatus, Kernel, KernelConfig, MockRail, PermitStore,
    Rail, Result, Signer, SqliteStore, TrustKeys,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const CRASH_DIRECTORY: &str = "AGENTROPY_TEST_CRASH_DIRECTORY";
const EXPECTED_EXIT: i32 = 73;

fn test_error(error: impl std::fmt::Display) -> Error {
    Error::new("TEST_ERROR", error.to_string())
}

#[test]
fn competing_connections_commit_one_intent() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let path = directory.path().join("authority.sqlite");
    let start = Arc::new(Barrier::new(2));
    let checks = Arc::new(AtomicUsize::new(0));
    let contenders = [SqliteStore::open(&path)?, SqliteStore::open(&path)?];
    let workers = contenders.map(|store| {
        let start = Arc::clone(&start);
        let checks = Arc::clone(&checks);
        thread::spawn(move || {
            start.wait();
            store.claim("p", "binding", b"action", &mut || {
                checks.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        })
    });
    let [first, second] = workers;
    let results = [
        first
            .join()
            .map_err(|_| test_error("first executor panicked"))??,
        second
            .join()
            .map_err(|_| test_error("second executor panicked"))??,
    ];
    assert!(results.contains(&Claim::New));
    assert!(results.contains(&Claim::Pending));
    assert_eq!(checks.load(Ordering::SeqCst), 1);

    let store = SqliteStore::open(path)?;
    assert_eq!(store.complete("p", "binding", b"receipt-1")?, b"receipt-1");
    assert_eq!(store.complete("p", "binding", b"receipt-2")?, b"receipt-1");
    assert!(!store.revoke("p")?);
    let mut forbidden = || Err(test_error("existing intent read freshness"));
    assert_eq!(
        store.claim("p", "binding", b"changed-action", &mut forbidden)?,
        Claim::Conflict,
    );
    assert_eq!(
        store.claim("p", "binding", b"action", &mut forbidden)?,
        Claim::Completed(b"receipt-1".to_vec()),
    );
    Ok(())
}

#[test]
fn revocation_survives_reopen_without_creating_an_intent() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let path = directory.path().join("authority.sqlite");
    assert!(SqliteStore::open(&path)?.revoke("p")?);
    let store = SqliteStore::open(path)?;
    assert_eq!(
        store.claim("p", "binding", b"action", &mut || Err(test_error(
            "revoked permit read freshness"
        )))?,
        Claim::Revoked,
    );
    assert_eq!(
        store
            .complete("p", "binding", b"receipt")
            .err()
            .map(|error| error.code),
        Some("PERMIT_BINDING"),
    );
    Ok(())
}

#[test]
fn mock_rail_checks_observation_limits_before_opening() -> Result<()> {
    let directory = tempfile::tempdir().map_err(test_error)?;
    let path = directory.path().join("rail.sqlite");
    let mut nested = Value::Null;
    for _ in 0..31 {
        nested = json!([nested]);
    }
    let outcome = json!({"nested":nested});
    assert!(agentropy::canonical::encode(&outcome).is_ok());
    assert_eq!(
        MockRail::open(&path, outcome).err().map(|error| error.code),
        Some("INVALID_OUTCOME"),
    );
    assert!(!path.exists());
    Ok(())
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum Boundary {
    BeforeIntent,
    BeforeEffect,
    AfterEffect,
    AfterReceipt,
}

#[derive(Deserialize, Serialize)]
struct Fixture {
    boundary: Boundary,
    authority: Signer,
    receipt: Signer,
    permit: Envelope,
}

fn action() -> Value {
    json!({"id":"payout-1","kind":"payment","params":{"amount":7500}})
}

fn snapshot() -> Value {
    json!({"contract":{"id":"test","version":1,"evidence":[],"preconditions":[],"postconditions":[]},
           "state":{"limit":10000}})
}

fn rail(path: &Path) -> Result<MockRail> {
    MockRail::open(
        path.join("rail.sqlite"),
        json!({"status":"paid","reference":"local-1"}),
    )
}

fn kernel(
    fixture: &Fixture,
    path: &Path,
    clock: Arc<dyn Clock>,
    rail: Arc<dyn Rail>,
) -> Result<Kernel> {
    Kernel::new(KernelConfig {
        authority: fixture.authority.clone(),
        receipt_signer: fixture.receipt.clone(),
        audience: "payments".to_owned(),
        evidence_keys: TrustKeys::new(),
        clock,
        state_provider: Arc::new(|_: &Value| Ok(snapshot())),
        store: Arc::new(SqliteStore::open(path.join("authority.sqlite"))?),
        rail,
    })
}

struct InterruptedRail {
    inner: MockRail,
    boundary: Boundary,
}

impl Rail for InterruptedRail {
    fn dispatch(
        &self,
        key: &str,
        action: &Value,
        check: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Option<Value>> {
        if self.boundary == Boundary::BeforeEffect {
            exit(EXPECTED_EXIT);
        }
        let observed = self.inner.dispatch(key, action, check)?;
        if self.boundary == Boundary::AfterEffect {
            exit(EXPECTED_EXIT);
        }
        Ok(observed)
    }

    fn lookup(&self, key: &str, action: &Value) -> Result<Option<Value>> {
        self.inner.lookup(key, action)
    }
}

#[test]
fn crash_worker() -> Result<()> {
    let Some(directory) = std::env::var_os(CRASH_DIRECTORY) else {
        return Ok(());
    };
    let directory = Path::new(&directory);
    let data = fs::read(directory.join("fixture.json")).map_err(test_error)?;
    let fixture: Fixture = serde_json::from_slice(&data).map_err(test_error)?;
    let boundary = fixture.boundary;
    let clock = Arc::new(move || {
        if boundary == Boundary::BeforeIntent {
            exit(EXPECTED_EXIT);
        }
        Ok(10)
    });
    let rail = Arc::new(InterruptedRail {
        inner: rail(directory)?,
        boundary,
    });
    let execution =
        kernel(&fixture, directory, clock, rail)?.execute(&action(), &fixture.permit)?;
    assert_eq!(execution.status, ExecutionStatus::Completed);
    assert!(boundary == Boundary::AfterReceipt);
    exit(EXPECTED_EXIT);
}

#[test]
fn crash_boundaries_preserve_one_effect_and_its_receipt() -> Result<()> {
    for boundary in [
        Boundary::BeforeIntent,
        Boundary::BeforeEffect,
        Boundary::AfterEffect,
        Boundary::AfterReceipt,
    ] {
        let directory = tempfile::tempdir().map_err(test_error)?;
        let path = directory.path();
        let authority = Signer::generate("authority")?;
        let permit = sign(
            &authority,
            "permit",
            &json!({
                "id":"ecf4bf5176b84db08d46663cd1311380",
                "audience":"payments",
                "issued_at":10,
                "expires_at":20,
                "action_digest":digest("action",&action())?,
                "snapshot_digest":digest("snapshot",&snapshot())?,
                "evidence_digest":"0".repeat(64),
                "decision_digest":"1".repeat(64),
            }),
        )?;
        let fixture = Fixture {
            boundary,
            authority,
            receipt: Signer::generate("receipt")?,
            permit,
        };
        let serialized = serde_json::to_vec(&fixture).map_err(test_error)?;
        fs::write(path.join("fixture.json"), serialized).map_err(test_error)?;
        let child = Command::new(std::env::current_exe().map_err(test_error)?)
            .args(["--exact", "crash_worker"])
            .env(CRASH_DIRECTORY, path)
            .output()
            .map_err(test_error)?;
        assert_eq!(
            child.status.code(),
            Some(EXPECTED_EXIT),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );

        let clock = Arc::new(move || {
            if boundary == Boundary::BeforeIntent {
                Ok(10)
            } else {
                Err(test_error("recovery read the trusted clock"))
            }
        });
        let worker = kernel(&fixture, path, clock, Arc::new(rail(path)?))?;
        let recovered = worker.execute(&action(), &fixture.permit)?;
        let expected_count = if boundary == Boundary::BeforeEffect {
            assert_eq!(recovered.status, ExecutionStatus::Unknown);
            assert!(recovered.receipt.is_none());
            0
        } else {
            assert_eq!(recovered.status, ExecutionStatus::Completed);
            assert!(recovered.receipt.is_some());
            1
        };
        let repeated = worker.execute(&action(), &fixture.permit)?;
        assert_eq!(repeated.receipt, recovered.receipt);
        let db = rusqlite::Connection::open(path.join("rail.sqlite")).map_err(test_error)?;
        let effects: i64 = db
            .query_row("SELECT COUNT(*) FROM mock_effects", [], |row| row.get(0))
            .map_err(test_error)?;
        assert_eq!(effects, expected_count);
    }
    Ok(())
}

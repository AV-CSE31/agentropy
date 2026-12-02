use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Value, json};

use crate::canonical::{digest, encode, normalize, parse};
use crate::protocol::{
    Authorization, Issuer, PermitBody, authorize_at, check_permit, validate_action,
};
use crate::signing::{Envelope, Signer, TrustKeys, sign, verify};
use crate::{Error, Result, identifier};

/// An executor-owned clock that supplies Unix seconds.
pub trait Clock: Send + Sync {
    fn now(&self) -> Result<i64>;
}

impl<F> Clock for F
where
    F: Fn() -> Result<i64> + Send + Sync,
{
    fn now(&self) -> Result<i64> {
        self()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<i64> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::new("CLOCK_ERROR", "system clock predates the Unix epoch"))?;
        i64::try_from(elapsed.as_secs())
            .map_err(|_| Error::new("CLOCK_ERROR", "system clock value is out of range"))
    }
}

/// Supplies the current trusted contract and state for a canonical action.
pub trait StateProvider: Send + Sync {
    fn snapshot(&self, action: &Value) -> Result<Value>;
}

impl<F> StateProvider for F
where
    F: Fn(&Value) -> Result<Value> + Send + Sync,
{
    fn snapshot(&self, action: &Value) -> Result<Value> {
        self(action)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Claim {
    New,
    Pending,
    Completed(Vec<u8>),
    Revoked,
    Conflict,
}

/// Durable permit state. Implementations serialize competing first claims.
pub trait PermitStore: Send + Sync {
    /// Atomically claim a permit and write its exact dispatch intent.
    ///
    /// Run `check` inside the write transaction exclusively for a vacant permit ID.
    /// Existing intents must match `binding` before being returned.
    fn claim(
        &self,
        id: &str,
        binding: &str,
        intent: &[u8],
        check: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Claim>;

    /// Persist the receipt and return the first accepted receipt for this binding.
    fn complete(&self, id: &str, binding: &str, receipt: &[u8]) -> Result<Vec<u8>>;

    /// Record a revocation tombstone. Existing intents cannot be revoked.
    fn revoke(&self, id: &str) -> Result<bool>;
}

/// A trusted effect adapter with authoritative lookup for its idempotency keys.
pub trait Rail: Send + Sync {
    /// Invoke `check` immediately before starting a new effect.
    /// Return an observed outcome object within the signed receipt limits, or
    /// `None` when the outcome is unknown.
    fn dispatch(
        &self,
        key: &str,
        action: &Value,
        check: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Option<Value>>;

    /// Observe the exact dispatched action without starting an effect.
    fn lookup(&self, key: &str, action: &Value) -> Result<Option<Value>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionStatus {
    Completed,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct Execution {
    pub status: ExecutionStatus,
    pub receipt: Option<Envelope>,
}

pub struct KernelConfig {
    pub authority: Signer,
    pub receipt_signer: Signer,
    pub audience: String,
    pub evidence_keys: TrustKeys,
    pub clock: Arc<dyn Clock>,
    pub state_provider: Arc<dyn StateProvider>,
    pub store: Arc<dyn PermitStore>,
    pub rail: Arc<dyn Rail>,
}

pub struct Kernel {
    config: KernelConfig,
    permit_keys: TrustKeys,
    receipt_keys: TrustKeys,
}

impl Kernel {
    pub fn new(config: KernelConfig) -> Result<Self> {
        if !identifier(&config.audience) {
            return Err(Error::new("INVALID_AUDIENCE", "invalid executor audience"));
        }
        let permit_keys = TrustKeys::from([(
            config.authority.id().to_owned(),
            config.authority.public_key().to_owned(),
        )]);
        let receipt_keys = TrustKeys::from([(
            config.receipt_signer.id().to_owned(),
            config.receipt_signer.public_key().to_owned(),
        )]);
        Ok(Self {
            config,
            permit_keys,
            receipt_keys,
        })
    }

    pub fn authorize(
        &self,
        action: &Value,
        evidence: &[Envelope],
        ttl_seconds: u64,
    ) -> Result<Authorization> {
        let action = normalize(action)?;
        validate_action(&action)?;
        let snapshot = self.config.state_provider.snapshot(&action)?;
        let issuer = Issuer {
            authority: &self.config.authority,
            audience: &self.config.audience,
            evidence_keys: &self.config.evidence_keys,
        };
        authorize_at(
            issuer,
            &action,
            &snapshot,
            evidence,
            ttl_seconds,
            self.config.clock.now()?,
        )
    }

    pub fn execute(&self, action: &Value, permit: &Envelope) -> Result<Execution> {
        let action = normalize(action)?;
        validate_action(&action)?;
        let body = check_permit(permit, &self.permit_keys, &self.config.audience)?;
        if digest("action", &action)? != body.action_digest {
            return Err(Error::new(
                "PERMIT_BINDING",
                "permit binds a different action",
            ));
        }
        let wire = serde_json::to_value(permit)
            .map_err(|error| Error::new("INVALID_PERMIT", error.to_string()))?;
        let binding = digest("permit", &wire)?;
        let intent = encode(&action)?;
        let mut check = || self.check_fresh(&body, &action);
        let outcome = match self
            .config
            .store
            .claim(&body.id, &binding, &intent, &mut check)?
        {
            Claim::New => self.config.rail.dispatch(&binding, &action, &mut check)?,
            Claim::Pending => self.config.rail.lookup(&binding, &action)?,
            Claim::Completed(receipt) => return self.completed(&body.id, &binding, &receipt),
            Claim::Revoked => return Err(Error::new("PERMIT_REVOKED", "permit was revoked")),
            Claim::Conflict => {
                return Err(Error::new(
                    "PERMIT_BINDING",
                    "permit ID has a different binding",
                ));
            }
        };
        let Some(outcome) = outcome else {
            return Ok(Execution {
                status: ExecutionStatus::Unknown,
                receipt: None,
            });
        };
        if !outcome.is_object() {
            return Err(Error::new(
                "INVALID_OUTCOME",
                "rail result must be an object",
            ));
        }
        let receipt = sign(
            &self.config.receipt_signer,
            "receipt",
            &json!({
                "permit_id": body.id,
                "permit_digest": binding,
                "outcome": outcome,
            }),
        )?;
        let wire = serde_json::to_value(&receipt)
            .map_err(|error| Error::new("INVALID_RECEIPT", error.to_string()))?;
        let persisted = self
            .config
            .store
            .complete(&body.id, &binding, &encode(&wire)?)?;
        self.completed(&body.id, &binding, &persisted)
    }

    pub fn revoke(&self, permit: &Envelope) -> Result<bool> {
        let body = check_permit(permit, &self.permit_keys, &self.config.audience)?;
        self.config.store.revoke(&body.id)
    }

    fn check_fresh(&self, body: &PermitBody, action: &Value) -> Result<()> {
        let now = self.config.clock.now()?;
        if now < body.issued_at {
            return Err(Error::new(
                "PERMIT_NOT_YET_VALID",
                "permit is not yet valid",
            ));
        }
        if now >= body.expires_at {
            return Err(Error::new("PERMIT_EXPIRED", "permit has expired"));
        }
        let snapshot = self.config.state_provider.snapshot(action)?;
        if digest("snapshot", &snapshot)? != body.snapshot_digest {
            return Err(Error::new(
                "SNAPSHOT_CHANGED",
                "permit snapshot no longer matches",
            ));
        }
        Ok(())
    }

    fn completed(&self, id: &str, binding: &str, receipt: &[u8]) -> Result<Execution> {
        let envelope: Envelope = serde_json::from_value(parse(receipt)?)
            .map_err(|error| Error::new("INVALID_RECEIPT", error.to_string()))?;
        let body = verify(&envelope, "receipt", &self.receipt_keys)?;
        if body.as_object().is_none_or(|body| body.len() != 3)
            || body.get("permit_id").and_then(Value::as_str) != Some(id)
            || body.get("permit_digest").and_then(Value::as_str) != Some(binding)
            || !body.get("outcome").is_some_and(Value::is_object)
        {
            return Err(Error::new(
                "PERMIT_BINDING",
                "stored receipt has a different binding",
            ));
        }
        Ok(Execution {
            status: ExecutionStatus::Completed,
            receipt: Some(envelope),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    use super::*;

    #[derive(Default)]
    enum Row {
        #[default]
        Vacant,
        Revoked,
        Intent {
            binding: String,
            receipt: Option<Vec<u8>>,
        },
    }

    #[derive(Default)]
    struct MemoryStore(Mutex<Row>);

    impl PermitStore for MemoryStore {
        fn claim(
            &self,
            _id: &str,
            binding: &str,
            _intent: &[u8],
            check: &mut dyn FnMut() -> Result<()>,
        ) -> Result<Claim> {
            let mut row = self.0.lock().map_err(test_lock)?;
            match &*row {
                Row::Vacant => {
                    check()?;
                    *row = Row::Intent {
                        binding: binding.to_owned(),
                        receipt: None,
                    };
                    Ok(Claim::New)
                }
                Row::Revoked => Ok(Claim::Revoked),
                Row::Intent {
                    binding: current,
                    receipt,
                } if current == binding => {
                    Ok(receipt.clone().map_or(Claim::Pending, Claim::Completed))
                }
                Row::Intent { .. } => Ok(Claim::Conflict),
            }
        }

        fn complete(&self, _id: &str, binding: &str, receipt: &[u8]) -> Result<Vec<u8>> {
            let mut row = self.0.lock().map_err(test_lock)?;
            match &mut *row {
                Row::Intent {
                    binding: current,
                    receipt: persisted,
                } if current == binding => {
                    Ok(persisted.get_or_insert_with(|| receipt.to_vec()).clone())
                }
                _ => Err(Error::new("TEST_STORE", "missing claimed intent")),
            }
        }

        fn revoke(&self, _id: &str) -> Result<bool> {
            let mut row = self.0.lock().map_err(test_lock)?;
            if matches!(*row, Row::Intent { .. }) {
                return Ok(false);
            }
            *row = Row::Revoked;
            Ok(true)
        }
    }

    fn test_lock<T>(_: std::sync::PoisonError<T>) -> Error {
        Error::new("TEST_LOCK", "test lock poisoned")
    }

    #[derive(Default)]
    struct TestRail {
        calls: AtomicUsize,
        observations: Mutex<Option<(String, Value)>>,
    }

    impl Rail for TestRail {
        fn dispatch(
            &self,
            key: &str,
            _action: &Value,
            check: &mut dyn FnMut() -> Result<()>,
        ) -> Result<Option<Value>> {
            check()?;
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.observations.lock().map_err(test_lock)? = Some((
                key.to_owned(),
                json!({"status":"paid","reference":"payment-123"}),
            ));
            Ok(None)
        }

        fn lookup(&self, key: &str, _action: &Value) -> Result<Option<Value>> {
            let observations = self.observations.lock().map_err(test_lock)?;
            Ok(observations
                .as_ref()
                .filter(|(current, _)| current == key)
                .map(|(_, outcome)| outcome.clone()))
        }
    }

    fn sample() -> (Value, Value) {
        (
            json!({"id":"action-1","kind":"payment","params":{"amount":50}}),
            json!({
                "contract":{"id":"execution-test","version":1,"evidence":[],"preconditions":[],"postconditions":[]},
                "state":{"limit":100}
            }),
        )
    }

    fn fixture_permit(authority: &Signer, action: &Value, snapshot: &Value) -> Result<Envelope> {
        sign(
            authority,
            "permit",
            &json!({
                "id":"53d91dd208214a4da6bb81640820b555",
                "audience":"payments",
                "issued_at":10,
                "expires_at":20,
                "action_digest":digest("action",action)?,
                "snapshot_digest":digest("snapshot",snapshot)?,
                "evidence_digest":"0".repeat(64),
                "decision_digest":"1".repeat(64),
            }),
        )
    }

    fn config(
        authority: Signer,
        clock: Arc<dyn Clock>,
        state_provider: Arc<dyn StateProvider>,
        rail: Arc<TestRail>,
    ) -> Result<Kernel> {
        Kernel::new(KernelConfig {
            authority,
            receipt_signer: Signer::generate("receipt-test")?,
            audience: "payments".to_owned(),
            evidence_keys: TrustKeys::new(),
            clock,
            state_provider,
            store: Arc::new(MemoryStore::default()),
            rail,
        })
    }

    #[test]
    fn recovery_routes_an_expired_pending_intent_to_lookup_without_freshness() -> Result<()> {
        let (action, snapshot) = sample();
        let authority = Signer::generate("authority-test")?;
        let permit = fixture_permit(&authority, &action, &snapshot)?;
        let rail = Arc::new(TestRail::default());
        let now = Arc::new(AtomicI64::new(10));
        let reads = Arc::new(AtomicUsize::new(0));
        let clock = {
            let now = Arc::clone(&now);
            Arc::new(move || Ok(now.load(Ordering::SeqCst)))
        };
        let provider = {
            let reads = Arc::clone(&reads);
            Arc::new(move |_: &Value| {
                if reads.fetch_add(1, Ordering::SeqCst) >= 2 {
                    return Err(Error::new("TEST_FRESHNESS", "unexpected freshness read"));
                }
                Ok(snapshot.clone())
            })
        };
        let kernel = config(authority, clock, provider, Arc::clone(&rail))?;

        assert_eq!(
            kernel.execute(&action, &permit)?.status,
            ExecutionStatus::Unknown
        );
        now.store(20, Ordering::SeqCst);
        let recovered = kernel.execute(&action, &permit)?;
        assert_eq!(recovered.status, ExecutionStatus::Completed);
        assert!(recovered.receipt.is_some());
        assert_eq!(kernel.execute(&action, &permit)?.receipt, recovered.receipt);
        assert_eq!(rail.calls.load(Ordering::SeqCst), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        assert!(!kernel.revoke(&permit)?);
        Ok(())
    }

    #[test]
    fn failed_freshness_at_effect_start_leaves_recovery_only() -> Result<()> {
        let (action, snapshot) = sample();
        let authority = Signer::generate("authority-test")?;
        let permit = fixture_permit(&authority, &action, &snapshot)?;
        let reads = AtomicUsize::new(0);
        let provider = Arc::new(
            move |_: &Value| match reads.fetch_add(1, Ordering::SeqCst) {
                0 => Ok(snapshot.clone()),
                1 => Ok(json!({"changed":true})),
                _ => Err(Error::new("TEST_FRESHNESS", "unexpected freshness read")),
            },
        );
        let rail = Arc::new(TestRail::default());
        let kernel = config(authority, Arc::new(|| Ok(10)), provider, Arc::clone(&rail))?;

        assert_eq!(
            kernel
                .execute(&action, &permit)
                .err()
                .map(|error| error.code),
            Some("SNAPSHOT_CHANGED")
        );
        assert_eq!(
            kernel.execute(&action, &permit)?.status,
            ExecutionStatus::Unknown
        );
        assert_eq!(rail.calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn tombstone_blocks_first_presentation_without_reading_freshness() -> Result<()> {
        let (action, snapshot) = sample();
        let authority = Signer::generate("authority-test")?;
        let permit = fixture_permit(&authority, &action, &snapshot)?;
        let rail = Arc::new(TestRail::default());
        let kernel = config(
            authority,
            Arc::new(|| Err(Error::new("TEST_FRESHNESS", "unexpected clock read"))),
            Arc::new(|_: &Value| Err(Error::new("TEST_FRESHNESS", "unexpected state read"))),
            Arc::clone(&rail),
        )?;
        let mut changed_action = action.clone();
        let amount = changed_action
            .pointer_mut("/params/amount")
            .ok_or_else(|| Error::new("TEST", "fixture amount is missing"))?;
        *amount = json!(51);
        assert_eq!(
            kernel
                .execute(&changed_action, &permit)
                .err()
                .map(|error| error.code),
            Some("PERMIT_BINDING")
        );
        assert!(kernel.revoke(&permit)?);
        assert_eq!(
            kernel
                .execute(&action, &permit)
                .err()
                .map(|error| error.code),
            Some("PERMIT_REVOKED")
        );
        assert_eq!(rail.calls.load(Ordering::SeqCst), 0);
        Ok(())
    }
}

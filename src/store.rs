//! Local SQLite permit storage and a durable synthetic effect adapter.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::canonical::{encode, parse};
use crate::signing::MAX_PAYLOAD_BYTES;
use crate::{Claim, Error, PermitStore, Rail, Result};

pub(crate) fn connect(path: &Path) -> Result<Connection> {
    let connection = Connection::open(path).map_err(sqlite_error)?;
    connection
        .busy_timeout(Duration::from_secs(15))
        .map_err(sqlite_error)?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(sqlite_error)?;
    Ok(connection)
}

pub(crate) fn sqlite_error(error: rusqlite::Error) -> Error {
    Error::new("SQLITE_ERROR", error.to_string())
}

pub(crate) fn lock(connection: &Mutex<Connection>) -> Result<MutexGuard<'_, Connection>> {
    connection
        .lock()
        .map_err(|_| Error::new("SQLITE_ERROR", "SQLite connection lock was poisoned"))
}

/// A local permit ledger that atomically consumes a permit and saves its dispatch intent.
pub struct SqliteStore {
    connection: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let connection = connect(path.as_ref())?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS permit_ledger (
                    id TEXT NOT NULL PRIMARY KEY,
                    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
                    binding TEXT,
                    intent BLOB,
                    receipt BLOB,
                    CHECK (
                        (revoked = 1 AND binding IS NULL AND intent IS NULL AND receipt IS NULL)
                        OR (revoked = 0 AND binding IS NOT NULL AND intent IS NOT NULL)
                    )
                );",
            )
            .map_err(sqlite_error)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }
}

impl PermitStore for SqliteStore {
    fn claim(
        &self,
        id: &str,
        binding: &str,
        intent: &[u8],
        check: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Claim> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let row = transaction
            .query_row(
                "SELECT revoked, binding, intent, receipt FROM permit_ledger WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, bool>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_error)?;
        let claim = match row {
            Some((true, _, _, _)) => Claim::Revoked,
            Some((false, stored_binding, stored_intent, receipt)) => {
                if stored_binding.as_deref() != Some(binding)
                    || stored_intent.as_deref() != Some(intent)
                {
                    Claim::Conflict
                } else {
                    receipt.map_or(Claim::Pending, Claim::Completed)
                }
            }
            None => {
                check()?;
                transaction
                    .execute(
                        "INSERT INTO permit_ledger (id, revoked, binding, intent) VALUES (?1, 0, ?2, ?3)",
                        params![id, binding, intent],
                    )
                    .map_err(sqlite_error)?;
                Claim::New
            }
        };
        transaction.commit().map_err(sqlite_error)?;
        Ok(claim)
    }

    fn complete(&self, id: &str, binding: &str, receipt: &[u8]) -> Result<Vec<u8>> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        transaction
            .execute(
                "UPDATE permit_ledger SET receipt = ?3
                 WHERE id = ?1 AND binding = ?2 AND revoked = 0 AND receipt IS NULL",
                params![id, binding, receipt],
            )
            .map_err(sqlite_error)?;
        let persisted = transaction
            .query_row(
                "SELECT receipt FROM permit_ledger WHERE id = ?1 AND binding = ?2 AND revoked = 0",
                params![id, binding],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(sqlite_error)?
            .ok_or_else(|| Error::new("PERMIT_BINDING", "no matching dispatch intent"))?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(persisted)
    }

    fn revoke(&self, id: &str) -> Result<bool> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO permit_ledger (id, revoked) VALUES (?1, 1) ON CONFLICT(id) DO NOTHING",
                [id],
            )
            .map_err(sqlite_error)?;
        let revoked = transaction
            .query_row(
                "SELECT revoked FROM permit_ledger WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .map_err(sqlite_error)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(revoked)
    }
}

/// A synthetic rail that durably records one observation per exact-action key.
pub struct MockRail {
    connection: Mutex<Connection>,
    outcome: Vec<u8>,
}

impl MockRail {
    pub fn open(path: impl AsRef<Path>, outcome: Value) -> Result<Self> {
        if !outcome.is_object() {
            return Err(Error::new(
                "INVALID_OUTCOME",
                "mock rail outcome must be an object",
            ));
        }
        // Check the complete receipt shape at its maximum permit identity length.
        let receipt = encode(&json!({
            "permit_id": "a".repeat(128),
            "permit_digest": "a".repeat(64),
            "outcome": outcome,
        }))
        .map_err(|error| Error::new("INVALID_OUTCOME", error.to_string()))?;
        if receipt.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::new(
                "INVALID_OUTCOME",
                "mock rail outcome exceeds receipt size limit",
            ));
        }
        let outcome = encode(&outcome)?;
        let connection = connect(path.as_ref())?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS mock_effects (
                    effect_key TEXT NOT NULL PRIMARY KEY,
                    action BLOB NOT NULL,
                    outcome BLOB NOT NULL
                );",
            )
            .map_err(sqlite_error)?;
        Ok(Self {
            connection: Mutex::new(connection),
            outcome,
        })
    }
}

impl Rail for MockRail {
    fn dispatch(
        &self,
        key: &str,
        action: &Value,
        check: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Option<Value>> {
        let action = encode(action)?;
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let outcome = if let Some(existing) = observed(&transaction, key, &action)? {
            existing
        } else {
            check()?;
            transaction
                .execute(
                    "INSERT INTO mock_effects (effect_key, action, outcome) VALUES (?1, ?2, ?3)",
                    params![key, action, self.outcome],
                )
                .map_err(sqlite_error)?;
            parse(&self.outcome)?
        };
        transaction.commit().map_err(sqlite_error)?;
        Ok(Some(outcome))
    }

    fn lookup(&self, key: &str, action: &Value) -> Result<Option<Value>> {
        let action = encode(action)?;
        let connection = lock(&self.connection)?;
        observed(&connection, key, &action)
    }
}

fn observed(connection: &Connection, key: &str, action: &[u8]) -> Result<Option<Value>> {
    let effect = connection
        .query_row(
            "SELECT action, outcome FROM mock_effects WHERE effect_key = ?1",
            [key],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .map_err(sqlite_error)?;
    match effect {
        Some((stored_action, outcome)) if stored_action.as_slice() == action => {
            let outcome = parse(&outcome)?;
            if !outcome.is_object() {
                return Err(Error::new(
                    "INVALID_OUTCOME",
                    "stored mock outcome must be an object",
                ));
            }
            Ok(Some(outcome))
        }
        Some(_) => Err(Error::new(
            "PERMIT_BINDING",
            "effect key binds a different action",
        )),
        None => Ok(None),
    }
}

//! The gate's own record of what it claimed, held and executed.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::store::{connect, lock, sqlite_error};
use crate::{Error, Result};

pub(crate) const PENDING: &str = "pending";
pub(crate) const UNKNOWN: &str = "unknown";
pub(crate) const VERIFIED: &str = "verified";
pub(crate) const VIOLATED: &str = "violated";
const RELEASED: &str = "released";

/// One claimed business key.
#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub status: String,
    pub args_digest: String,
    pub request: Vec<u8>,
    pub decision: Vec<u8>,
    pub result: Option<Vec<u8>>,
}

pub(crate) struct Entry<'a> {
    pub tool: &'a str,
    pub key: &'a str,
    pub args_digest: &'a str,
    pub principal: &'a str,
    pub scope: &'a str,
    pub amount: i64,
    pub now: i64,
    pub request: &'a [u8],
    pub decision: &'a [u8],
}

/// Running totals for one tool and quota scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Totals {
    pub used: i64,
    pub count: i64,
}

pub(crate) enum Claimed {
    New,
    Existing(Row),
    /// Totals moved between the policy decision and the claim.
    Stale,
}

/// SQLite ledger of claimed keys, holds and approvals.
pub struct Ledger {
    connection: Mutex<Connection>,
}

fn row(connection: &Connection, tool: &str, key: &str) -> Result<Option<Row>> {
    connection
        .query_row(
            "SELECT status, args_digest, request, decision, result FROM gate_actions
             WHERE tool = ?1 AND key = ?2 AND status != ?3",
            params![tool, key, RELEASED],
            |row| {
                Ok(Row {
                    status: row.get(0)?,
                    args_digest: row.get(1)?,
                    request: row.get(2)?,
                    decision: row.get(3)?,
                    result: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(sqlite_error)
}

fn totals(connection: &Connection, tool: &str, scope: &str, since: i64) -> Result<Totals> {
    // SQLite raises an error if the sum leaves the 64-bit range.
    connection
        .query_row(
            "SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM gate_actions
             WHERE tool = ?1 AND scope = ?2 AND status != ?3 AND created_at > ?4",
            params![tool, scope, RELEASED, since],
            |row| {
                Ok(Totals {
                    used: row.get(0)?,
                    count: row.get(1)?,
                })
            },
        )
        .map_err(sqlite_error)
}

impl Ledger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let connection = connect(path.as_ref())?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS gate_actions (
                    tool TEXT NOT NULL,
                    key TEXT NOT NULL,
                    args_digest TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    amount INTEGER NOT NULL CHECK (amount >= 0),
                    created_at INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('pending', 'unknown', 'verified', 'violated', 'released')
                    ),
                    request BLOB NOT NULL,
                    decision BLOB NOT NULL,
                    result BLOB,
                    PRIMARY KEY (tool, key)
                );
                CREATE TABLE IF NOT EXISTS gate_holds (
                    tool TEXT NOT NULL,
                    key TEXT NOT NULL,
                    args_digest TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    approved_by TEXT,
                    approved_at INTEGER,
                    PRIMARY KEY (tool, key)
                );",
            )
            .map_err(sqlite_error)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub(crate) fn find(&self, tool: &str, key: &str) -> Result<Option<Row>> {
        row(&*lock(&self.connection)?, tool, key)
    }

    pub(crate) fn totals(&self, tool: &str, scope: &str, since: i64) -> Result<Totals> {
        totals(&*lock(&self.connection)?, tool, scope, since)
    }

    /// Who approved these exact arguments for this key, if anyone.
    pub(crate) fn approval(
        &self,
        tool: &str,
        key: &str,
        args_digest: &str,
    ) -> Result<Option<String>> {
        lock(&self.connection)?
            .query_row(
                "SELECT approved_by FROM gate_holds
                 WHERE tool = ?1 AND key = ?2 AND args_digest = ?3",
                params![tool, key, args_digest],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(sqlite_error)
    }

    /// Record a held request. Changed arguments discard an earlier approval.
    pub(crate) fn hold(
        &self,
        tool: &str,
        key: &str,
        args_digest: &str,
        principal: &str,
        now: i64,
    ) -> Result<()> {
        lock(&self.connection)?
            .execute(
                "INSERT INTO gate_holds (tool, key, args_digest, principal, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (tool, key) DO UPDATE SET
                    approved_by = CASE WHEN args_digest = excluded.args_digest
                                       THEN approved_by END,
                    approved_at = CASE WHEN args_digest = excluded.args_digest
                                       THEN approved_at END,
                    args_digest = excluded.args_digest,
                    principal = excluded.principal,
                    created_at = excluded.created_at",
                params![tool, key, args_digest, principal, now],
            )
            .map(|_| ())
            .map_err(sqlite_error)
    }

    /// Approve the held request for a key. Returns false when nothing is waiting.
    pub(crate) fn approve(&self, tool: &str, key: &str, by: &str, now: i64) -> Result<bool> {
        lock(&self.connection)?
            .execute(
                "UPDATE gate_holds SET approved_by = ?3, approved_at = ?4
                 WHERE tool = ?1 AND key = ?2 AND approved_by IS NULL",
                params![tool, key, by, now],
            )
            .map(|changed| changed == 1)
            .map_err(sqlite_error)
    }

    /// Claim a key if it is free and the totals the policy saw still hold.
    pub(crate) fn claim(&self, entry: &Entry<'_>, seen: Totals, since: i64) -> Result<Claimed> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        if let Some(existing) = row(&transaction, entry.tool, entry.key)? {
            return Ok(Claimed::Existing(existing));
        }
        if totals(&transaction, entry.tool, entry.scope, since)? != seen {
            return Ok(Claimed::Stale);
        }
        transaction
            .execute(
                "DELETE FROM gate_actions WHERE tool = ?1 AND key = ?2",
                params![entry.tool, entry.key],
            )
            .map_err(sqlite_error)?;
        transaction
            .execute(
                "INSERT INTO gate_actions (tool, key, args_digest, principal, scope, amount,
                                           created_at, status, request, decision)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    entry.tool,
                    entry.key,
                    entry.args_digest,
                    entry.principal,
                    entry.scope,
                    entry.amount,
                    entry.now,
                    PENDING,
                    entry.request,
                    entry.decision
                ],
            )
            .map_err(sqlite_error)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(Claimed::New)
    }

    /// Note that a claimed effect could not be confirmed either way.
    pub(crate) fn mark_unknown(&self, tool: &str, key: &str) -> Result<()> {
        lock(&self.connection)?
            .execute(
                "UPDATE gate_actions SET status = ?3 WHERE tool = ?1 AND key = ?2 AND status = ?4",
                params![tool, key, UNKNOWN, PENDING],
            )
            .map(|_| ())
            .map_err(sqlite_error)
    }

    /// Store a final result. The first final result for a key wins and is returned.
    pub(crate) fn finish(
        &self,
        tool: &str,
        key: &str,
        status: &str,
        result: &[u8],
    ) -> Result<Vec<u8>> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        transaction
            .execute(
                "UPDATE gate_actions SET status = ?3, result = ?4
                 WHERE tool = ?1 AND key = ?2 AND status IN (?5, ?6)",
                params![tool, key, status, result, PENDING, UNKNOWN],
            )
            .map_err(sqlite_error)?;
        let persisted = row(&transaction, tool, key)?
            .and_then(|row| row.result)
            .ok_or_else(|| Error::new("LEDGER_STATE", "no claimed action to finish"))?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(persisted)
    }

    /// Free a key whose effect an operator has established did not happen.
    pub(crate) fn release(&self, tool: &str, key: &str) -> Result<bool> {
        lock(&self.connection)?
            .execute(
                "UPDATE gate_actions SET status = ?3
                 WHERE tool = ?1 AND key = ?2 AND status IN (?4, ?5)",
                params![tool, key, RELEASED, PENDING, UNKNOWN],
            )
            .map(|changed| changed == 1)
            .map_err(sqlite_error)
    }
}

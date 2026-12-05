//! Durable attempts, approvals and preflight decisions.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::store::{connect, lock, sqlite_error};
use crate::{Error, Result};

pub(crate) const PENDING: &str = "pending";
pub(crate) const UNKNOWN: &str = "unknown";
pub(crate) const VERIFIED: &str = "verified";
pub(crate) const VIOLATED: &str = "violated";
pub(crate) const REJECTED: &str = "rejected";

#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub intent: String,
    pub tool: String,
    pub key: String,
    pub principal: String,
    pub status: String,
    pub created_at: i64,
    pub args_digest: String,
    pub request: Vec<u8>,
    pub decision: Vec<u8>,
    pub result: Option<Vec<u8>>,
}

fn attempt_state(row: Option<&Row>) -> Option<(&str, &str)> {
    row.map(|row| (row.intent.as_str(), row.status.as_str()))
}

pub(crate) struct Entry<'a> {
    pub intent: &'a str,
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

pub(crate) struct Review {
    pub challenge: String,
    pub approved_by: Option<String>,
    pub request: Vec<u8>,
    pub expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Totals {
    pub used: i64,
    pub count: i64,
}

pub(crate) enum Claimed {
    New,
    Stale,
}

pub struct Ledger {
    connection: Mutex<Connection>,
}

const ROW_COLUMNS: &str =
    "intent, tool, key, status, created_at, args_digest, request, decision, result, principal";

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        intent: row.get(0)?,
        tool: row.get(1)?,
        key: row.get(2)?,
        status: row.get(3)?,
        created_at: row.get(4)?,
        args_digest: row.get(5)?,
        request: row.get(6)?,
        decision: row.get(7)?,
        result: row.get(8)?,
        principal: row.get(9)?,
    })
}

fn latest(connection: &Connection, tool: &str, key: &str) -> Result<Option<Row>> {
    connection
        .query_row(
            &format!(
                "SELECT {ROW_COLUMNS} FROM gate_attempts
                  WHERE tool = ?1 AND key = ?2 ORDER BY id DESC LIMIT 1"
            ),
            params![tool, key],
            read_row,
        )
        .optional()
        .map_err(sqlite_error)
}

fn by_intent(connection: &Connection, intent: &str) -> Result<Option<Row>> {
    connection
        .query_row(
            &format!("SELECT {ROW_COLUMNS} FROM gate_attempts WHERE intent = ?1"),
            [intent],
            read_row,
        )
        .optional()
        .map_err(sqlite_error)
}

fn totals(connection: &Connection, tool: &str, scope: &str, since: i64) -> Result<Totals> {
    connection
        .query_row(
            "SELECT COALESCE(SUM(amount), 0), COUNT(*) FROM gate_attempts
         WHERE tool = ?1 AND scope = ?2 AND status NOT IN ('released', 'rejected')
           AND created_at > ?3",
            params![tool, scope, since],
            |row| {
                Ok(Totals {
                    used: row.get(0)?,
                    count: row.get(1)?,
                })
            },
        )
        .map_err(sqlite_error)
}

fn review(
    connection: &Connection,
    tool: &str,
    key: &str,
    args_digest: &str,
    principal: &str,
    now: i64,
) -> Result<Option<Review>> {
    connection
        .query_row(
            "SELECT challenge, approved_by, request, expires_at FROM gate_reviews
         WHERE tool = ?1 AND key = ?2 AND args_digest = ?3 AND principal = ?4 AND expires_at > ?5",
            params![tool, key, args_digest, principal, now],
            |row| {
                Ok(Review {
                    challenge: row.get(0)?,
                    approved_by: row.get(1)?,
                    request: row.get(2)?,
                    expires_at: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(sqlite_error)
}

fn log(connection: &Connection, record: &[u8]) -> Result<()> {
    connection
        .execute("INSERT INTO gate_decisions (record) VALUES (?1)", [record])
        .map(|_| ())
        .map_err(sqlite_error)
}

impl Ledger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut connection = connect(path.as_ref())?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS gate_attempts (
                id INTEGER PRIMARY KEY,
                intent TEXT NOT NULL UNIQUE,
                tool TEXT NOT NULL,
                key TEXT NOT NULL,
                args_digest TEXT NOT NULL,
                principal TEXT NOT NULL,
                scope TEXT NOT NULL,
                amount INTEGER NOT NULL CHECK (amount >= 0),
                created_at INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('pending', 'unknown', 'verified', 'violated', 'rejected', 'released')
                ),
                request BLOB NOT NULL,
                decision BLOB NOT NULL,
                result BLOB
            );
            CREATE INDEX IF NOT EXISTS gate_attempts_key ON gate_attempts(tool, key, id);
            CREATE INDEX IF NOT EXISTS gate_attempts_quota ON gate_attempts(tool, scope, created_at);
            CREATE TABLE IF NOT EXISTS gate_reviews (
                challenge TEXT PRIMARY KEY,
                tool TEXT NOT NULL,
                key TEXT NOT NULL,
                args_digest TEXT NOT NULL,
                principal TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                request BLOB NOT NULL,
                approved_by TEXT,
                UNIQUE(tool, key, args_digest, principal)
            );
            CREATE TABLE IF NOT EXISTS gate_decisions (
                id INTEGER PRIMARY KEY,
                record BLOB NOT NULL
            );",
        ).map_err(sqlite_error)?;
        let legacy: bool = transaction.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'gate_actions')",
            [], |row| row.get(0),
        ).map_err(sqlite_error)?;
        if legacy {
            // Preserve reservations, receipts and quota counts. Unsigned legacy
            // approvals are deliberately ineligible for the new flow.
            transaction
                .execute_batch(
                    "INSERT INTO gate_attempts
                    (intent, tool, key, args_digest, principal, scope, amount, created_at,
                     status, request, decision, result)
                 SELECT 'legacy:' || rowid, tool, key, args_digest, principal, scope,
                        amount, created_at, status, request, decision, result
                 FROM gate_actions;
                 ALTER TABLE gate_actions RENAME TO gate_actions_m1_archive;",
                )
                .map_err(sqlite_error)?;
        }
        transaction.commit().map_err(sqlite_error)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub(crate) fn latest(&self, tool: &str, key: &str) -> Result<Option<Row>> {
        latest(&*lock(&self.connection)?, tool, key)
    }

    pub(crate) fn lookup(&self, intent: &str) -> Result<Option<Row>> {
        by_intent(&*lock(&self.connection)?, intent)
    }

    pub(crate) fn totals(&self, tool: &str, scope: &str, since: i64) -> Result<Totals> {
        totals(&*lock(&self.connection)?, tool, scope, since)
    }

    pub(crate) fn review(
        &self,
        tool: &str,
        key: &str,
        digest: &str,
        principal: &str,
        now: i64,
    ) -> Result<Option<Review>> {
        review(&*lock(&self.connection)?, tool, key, digest, principal, now)
    }

    pub(crate) fn hold(
        &self,
        entry: &Entry<'_>,
        prior: Option<&Row>,
        expires_at: i64,
        decision_record: &[u8],
    ) -> Result<Option<String>> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let current = latest(&transaction, entry.tool, entry.key)?;
        if attempt_state(current.as_ref()) != attempt_state(prior) {
            return Ok(None);
        }
        transaction.execute(
            "INSERT INTO gate_reviews (challenge, tool, key, args_digest, principal, expires_at, request)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (tool, key, args_digest, principal) DO UPDATE SET
                 challenge = excluded.challenge, expires_at = excluded.expires_at, approved_by = NULL
             WHERE gate_reviews.expires_at <= ?8",
            params![entry.intent, entry.tool, entry.key, entry.args_digest, entry.principal,
                    expires_at, entry.request, entry.now],
        ).map_err(sqlite_error)?;
        let review = review(
            &transaction,
            entry.tool,
            entry.key,
            entry.args_digest,
            entry.principal,
            entry.now,
        )?
        .ok_or_else(|| Error::new("LEDGER_STATE", "held review was not recorded"))?;
        log(&transaction, decision_record)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(Some(review.challenge))
    }

    pub(crate) fn review_by_challenge(&self, challenge: &str, now: i64) -> Result<Option<Review>> {
        lock(&self.connection)?
            .query_row(
                "SELECT challenge, approved_by, request, expires_at FROM gate_reviews
             WHERE challenge = ?1 AND expires_at > ?2",
                params![challenge, now],
                |row| {
                    Ok(Review {
                        challenge: row.get(0)?,
                        approved_by: row.get(1)?,
                        request: row.get(2)?,
                        expires_at: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(sqlite_error)
    }

    pub(crate) fn approve(
        &self,
        tool: &str,
        key: &str,
        challenge: &str,
        by: &str,
        now: i64,
    ) -> Result<bool> {
        lock(&self.connection)?
            .execute(
                "UPDATE gate_reviews SET approved_by = ?4
             WHERE tool = ?1 AND key = ?2 AND challenge = ?3 AND approved_by IS NULL
               AND expires_at > ?5 AND principal != ?4",
                params![tool, key, challenge, by, now],
            )
            .map(|changed| changed == 1)
            .map_err(sqlite_error)
    }

    pub(crate) fn claim(
        &self,
        entry: &Entry<'_>,
        prior: Option<&Row>,
        seen: Totals,
        since: i64,
        approved_by: Option<&str>,
        decision_record: &[u8],
    ) -> Result<Claimed> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let current = latest(&transaction, entry.tool, entry.key)?;
        let approval = review(
            &transaction,
            entry.tool,
            entry.key,
            entry.args_digest,
            entry.principal,
            entry.now,
        )?
        .and_then(|review| review.approved_by);
        if attempt_state(current.as_ref()) != attempt_state(prior)
            || totals(&transaction, entry.tool, entry.scope, since)? != seen
            || approval.as_deref() != approved_by
        {
            return Ok(Claimed::Stale);
        }
        transaction.execute(
            "INSERT INTO gate_attempts (intent, tool, key, args_digest, principal, scope, amount,
                                        created_at, status, request, decision)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![entry.intent, entry.tool, entry.key, entry.args_digest, entry.principal,
                    entry.scope, entry.amount, entry.now, PENDING, entry.request, entry.decision],
        ).map_err(sqlite_error)?;
        transaction
            .execute(
                "DELETE FROM gate_reviews WHERE tool = ?1 AND key = ?2",
                params![entry.tool, entry.key],
            )
            .map_err(sqlite_error)?;
        log(&transaction, decision_record)?;
        transaction.commit().map_err(sqlite_error)?;
        Ok(Claimed::New)
    }

    pub(crate) fn mark_unknown(&self, intent: &str) -> Result<Option<Vec<u8>>> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        transaction.execute(
            "UPDATE gate_attempts SET status = 'unknown' WHERE intent = ?1 AND status = 'pending'",
            [intent],
        ).map_err(sqlite_error)?;
        let result = by_intent(&transaction, intent)?.and_then(|row| row.result);
        transaction.commit().map_err(sqlite_error)?;
        Ok(result)
    }

    pub(crate) fn finish(
        &self,
        intent: &str,
        status: &str,
        result: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let mut connection = lock(&self.connection)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        transaction
            .execute(
                "UPDATE gate_attempts SET status = ?2, result = ?3
             WHERE intent = ?1 AND status IN ('pending', 'unknown')",
                params![intent, status, result],
            )
            .map_err(sqlite_error)?;
        let persisted = by_intent(&transaction, intent)?.and_then(|row| row.result);
        transaction.commit().map_err(sqlite_error)?;
        Ok(persisted)
    }

    pub(crate) fn release(&self, tool: &str, key: &str) -> Result<bool> {
        lock(&self.connection)?
            .execute(
                "UPDATE gate_attempts SET status = 'released'
             WHERE id = (SELECT MAX(id) FROM gate_attempts WHERE tool = ?1 AND key = ?2)
               AND status = 'unknown'",
                params![tool, key],
            )
            .map(|changed| changed == 1)
            .map_err(sqlite_error)
    }

    pub(crate) fn log(&self, record: &[u8]) -> Result<()> {
        log(&*lock(&self.connection)?, record)
    }

    pub(crate) fn decision_log(&self, after: i64, limit: u32) -> Result<Vec<(i64, Vec<u8>)>> {
        let connection = lock(&self.connection)?;
        let mut statement = connection
            .prepare("SELECT id, record FROM gate_decisions WHERE id > ?1 ORDER BY id LIMIT ?2")
            .map_err(sqlite_error)?;
        statement
            .query_map(params![after, limit], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(sqlite_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(sqlite_error)
    }
}

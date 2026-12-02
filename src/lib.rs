#![forbid(unsafe_code)]

pub mod canonical;
mod execution;
pub mod gate;
mod policy;
pub mod protocol;
pub mod signing;
pub mod store;

use std::fmt;

use serde::{Deserialize, Serialize};

pub use execution::*;
pub use protocol::{Authorization, Trust, Verification, issue_evidence, verify_receipt};
pub use signing::{Envelope, Signer, TrustKeys};
pub use store::{MockRail, SqliteStore};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error {
    pub code: &'static str,
    message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClauseStatus {
    Satisfied,
    Violated,
    Unresolved,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClauseResult {
    pub id: String,
    pub status: ClauseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Allow,
    Deny,
    Hold,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub verdict: Verdict,
    pub clauses: Vec<ClauseResult>,
}

impl Decision {
    pub fn from_clauses(clauses: Vec<ClauseResult>) -> Self {
        let verdict = if clauses
            .iter()
            .any(|clause| clause.status == ClauseStatus::Violated)
        {
            Verdict::Deny
        } else if clauses.is_empty()
            || clauses
                .iter()
                .any(|clause| clause.status == ClauseStatus::Unresolved)
        {
            Verdict::Hold
        } else {
            Verdict::Allow
        };
        Self { verdict, clauses }
    }
}

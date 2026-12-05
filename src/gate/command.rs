//! Fact sources and effects that run a local command with a deadline.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::canonical::{MAX_BYTES, encode, parse};
use crate::{Error, Result};

use super::{Effect, EffectReport, Source};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TIMEOUT: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(5);

/// Runs `argv` with the request as JSON on standard input.
///
/// As a source, standard output must be one JSON value. A successful effect
/// command can explicitly report that it rolled back or declined the effect.
pub struct CommandLine {
    argv: Vec<String>,
    timeout: Duration,
}

impl CommandLine {
    pub fn new(argv: Vec<String>, timeout: Option<Duration>) -> Result<Self> {
        let timeout = timeout.unwrap_or(DEFAULT_TIMEOUT);
        if argv.first().is_none_or(String::is_empty) || timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(Error::new(
                "INVALID_BINDING",
                "a command needs a program and a timeout of at most 600 seconds",
            ));
        }
        Ok(Self { argv, timeout })
    }

    fn run(&self, request: &Value) -> Result<Vec<u8>> {
        let failed = |cause: &dyn std::fmt::Display| Error::new("SOURCE_FAILED", cause.to_string());
        let input = encode(request)?;
        let (program, arguments) = self
            .argv
            .split_first()
            .ok_or_else(|| failed(&"empty command"))?;
        let mut child = Command::new(program)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| failed(&error))?;
        // Feed and drain the pipes on their own threads so a command that
        // ignores its input or prints a lot cannot stall the deadline.
        if let Some(mut stdin) = child.stdin.take() {
            thread::spawn(move || {
                let _ = stdin.write_all(&input);
            });
        }
        let (sender, receiver) = mpsc::channel();
        if let Some(stdout) = child.stdout.take() {
            thread::spawn(move || {
                let mut output = Vec::new();
                let limit = u64::try_from(MAX_BYTES)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1);
                let read = stdout.take(limit).read_to_end(&mut output);
                let _ = sender.send(read.map(|_| output));
            });
        }
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().map_err(|error| failed(&error))? {
                break status;
            }
            if started.elapsed() >= self.timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::new("SOURCE_TIMEOUT", "command exceeded its timeout"));
            }
            thread::sleep(POLL);
        };
        if !status.success() {
            return Err(failed(&format!("command exited with {status}")));
        }
        let output = receiver
            .recv_timeout(self.timeout)
            .map_err(|error| failed(&error))?
            .map_err(|error| failed(&error))?;
        if output.len() > MAX_BYTES {
            return Err(failed(&"command output exceeds the byte limit"));
        }
        Ok(output)
    }
}

impl Source for CommandLine {
    fn read(&self, request: &Value) -> Result<Value> {
        parse(&self.run(request)?)
    }
}

impl Effect for CommandLine {
    fn run(&self, request: &Value) -> Result<()> {
        CommandLine::run(self, request).map(|_| ())
    }

    fn run_attempt(&self, request: &Value) -> Result<EffectReport> {
        let output = CommandLine::run(self, request)?;
        let reported = parse(&output).ok().and_then(|value| {
            value
                .get("outcome")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        Ok(match reported.as_deref() {
            Some("no_effect") => EffectReport::NoEffect,
            Some("unknown") => EffectReport::Unknown,
            _ => EffectReport::Succeeded,
        })
    }
}

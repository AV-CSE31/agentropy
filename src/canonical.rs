//! Bounded canonical UTF-8 JSON and domain-separated digests.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::num::IntErrorKind;

use serde::Deserializer;
use serde::de::{DeserializeSeed, Error as DeserializeError, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::{Error, Result};

/// Maximum size of a canonical JSON document, measured in bytes.
pub const MAX_BYTES: usize = 1_048_576;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 16_384;

/// Parse canonicalizable JSON and reject lossy or ambiguous input.
pub fn parse(input: &[u8]) -> Result<Value> {
    check_size(input.len())?;
    let json = check_tokens(input)?;
    let remaining = Cell::new(MAX_NODES);
    let mut deserializer = serde_json::Deserializer::from_slice(&json);
    NormalizingSeed {
        remaining: &remaining,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value))
    .map_err(|error| {
        let message = error.to_string();
        let code = if message.starts_with("DUPLICATE_KEY") {
            "DUPLICATE_KEY"
        } else if message.starts_with("JSON_NODES") {
            "JSON_NODES"
        } else {
            "INVALID_JSON"
        };
        Error::new(code, message)
    })
}

/// Normalize JSON values supplied by other Rust code.
pub fn normalize(value: &Value) -> Result<Value> {
    let remaining = Cell::new(MAX_NODES);
    normalize_at_depth(value, 0, &remaining)
}

/// Encode values with NFC strings, lexically ordered keys, and compact spacing.
pub fn encode(value: &Value) -> Result<Vec<u8>> {
    let value = normalize(value)?;
    let encoded = serde_json::to_vec(&value)
        .map_err(|error| Error::new("INVALID_JSON", error.to_string()))?;
    check_size(encoded.len())?;
    Ok(encoded)
}

/// Digest the canonical document within an ASCII protocol domain.
pub fn digest(domain: &str, value: &Value) -> Result<String> {
    if domain.is_empty() || !domain.is_ascii() || domain.as_bytes().contains(&0) {
        return Err(Error::new("INVALID_DOMAIN", "invalid JSON digest domain"));
    }
    let mut sha256 = Sha256::new();
    sha256.update(b"agentropy.v1/");
    sha256.update(domain.as_bytes());
    sha256.update(b"\0");
    sha256.update(encode(value)?);
    Ok(hex::encode(sha256.finalize()))
}

fn check_size(length: usize) -> Result<()> {
    if length > MAX_BYTES {
        return Err(Error::new("JSON_SIZE", "JSON exceeds the byte limit"));
    }
    Ok(())
}

fn check_depth(depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::new("JSON_DEPTH", "JSON exceeds the nesting limit"));
    }
    Ok(())
}

fn normalized_text(text: &str) -> String {
    text.nfc().collect()
}

fn consume_node(remaining: &Cell<usize>) -> Result<()> {
    let available = remaining
        .get()
        .checked_sub(1)
        .ok_or_else(|| Error::new("JSON_NODES", "JSON exceeds the value limit"))?;
    remaining.set(available);
    Ok(())
}

fn normalize_at_depth(value: &Value, depth: usize, remaining: &Cell<usize>) -> Result<Value> {
    consume_node(remaining)?;
    match value {
        Value::Object(object) => {
            let next = depth.saturating_add(1);
            check_depth(next)?;
            check_size(object.len())?;
            let mut sorted = BTreeMap::new();
            for (key, child) in object {
                check_size(key.len())?;
                let key = normalized_text(key);
                if sorted.contains_key(&key) {
                    return Err(Error::new("DUPLICATE_KEY", "duplicate normalized JSON key"));
                }
                sorted.insert(key, normalize_at_depth(child, next, remaining)?);
            }
            Ok(Value::Object(sorted.into_iter().collect()))
        }
        Value::Array(array) => {
            let next = depth.saturating_add(1);
            check_depth(next)?;
            check_size(array.len())?;
            array
                .iter()
                .map(|child| normalize_at_depth(child, next, remaining))
                .collect::<Result<Vec<Value>>>()
                .map(Value::Array)
        }
        Value::String(text) => {
            check_size(text.len())?;
            Ok(Value::String(normalized_text(text)))
        }
        Value::Number(number) => number.as_i64().map(Value::from).ok_or_else(|| {
            if number.is_f64() {
                Error::new("INVALID_NUMBER", "JSON numbers must be signed integers")
            } else {
                Error::new("INTEGER_OUT_OF_RANGE", "JSON integer must fit in i64")
            }
        }),
        Value::Bool(_) | Value::Null => Ok(value.clone()),
    }
}

// serde_json ordinarily parses numeric -0 through its floating-point path.
// Check number tokens before parsing and normalize that integer spelling to 0.
fn check_tokens(input: &[u8]) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len());
    let mut bytes = input.iter().copied().peekable();
    let mut string = false;
    let mut escaped = false;
    let mut depth: usize = 0;
    while let Some(byte) = bytes.next() {
        if string {
            output.push(byte);
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                string = false;
            }
            continue;
        }
        match byte {
            b'"' => string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                check_depth(depth)?;
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b'N' | b'I' => {
                return Err(Error::new("INVALID_NUMBER", "non-finite JSON number"));
            }
            b'-' | b'0'..=b'9' => {
                if byte == b'-' && bytes.peek() == Some(&b'I') {
                    return Err(Error::new("INVALID_NUMBER", "non-finite JSON number"));
                }
                let mut token = vec![byte];
                while let Some(next) = bytes
                    .next_if(|next| matches!(next, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'))
                {
                    token.push(next);
                }
                check_integer(&token)?;
                if token == b"-0" {
                    output.push(b'0');
                } else {
                    output.extend_from_slice(&token);
                }
                continue;
            }
            _ => (),
        }
        output.push(byte);
    }
    Ok(output)
}

fn check_integer(token: &[u8]) -> Result<()> {
    if token.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
        return Err(Error::new(
            "INVALID_NUMBER",
            "JSON numbers must be signed integers",
        ));
    }
    let text = std::str::from_utf8(token)
        .map_err(|error| Error::new("INVALID_JSON", error.to_string()))?;
    text.parse::<i64>().map(|_| ()).map_err(|error| {
        let code = match error.kind() {
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "INTEGER_OUT_OF_RANGE",
            _ => "INVALID_JSON",
        };
        Error::new(code, error.to_string())
    })
}

#[derive(Clone, Copy)]
struct NormalizingSeed<'a> {
    remaining: &'a Cell<usize>,
}

impl<'de> DeserializeSeed<'de> for NormalizingSeed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        consume_node(self.remaining)
            .map_err(|_| D::Error::custom("JSON_NODES: JSON exceeds the value limit"))?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NormalizingSeed<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an unambiguous JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(Value::String(normalized_text(value)))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: DeserializeError>(self, value: u64) -> std::result::Result<Self::Value, E> {
        i64::try_from(value).map(Value::from).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut array = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            array.push(value);
        }
        Ok(Value::Array(array))
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut sorted = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let normalized = normalized_text(&key);
            if sorted.contains_key(&normalized) {
                return Err(A::Error::custom(
                    "DUPLICATE_KEY: duplicate normalized JSON key",
                ));
            }
            sorted.insert(normalized, map.next_value_seed(self)?);
        }
        Ok(Value::Object(sorted.into_iter().collect()))
    }
}

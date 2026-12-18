//! `authenticatorGetInfo` response parsing.

use serde::Serialize;
use std::collections::BTreeMap;

use crate::cbor::Value;
use crate::error::Error;

/// Decoded `authenticatorGetInfo` response.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    /// AAGUID as lowercase hex.
    pub aaguid: String,
    pub options: BTreeMap<String, bool>,
    pub max_msg_size: u64,
    pub pin_uv_auth_protocols: Vec<u64>,
    pub max_credential_count_in_list: u64,
    pub max_credential_id_length: u64,
    pub transports: Vec<String>,
    pub algorithms: Vec<String>,
    pub min_pin_length: u64,
    pub firmware_version: u64,
    pub remaining_discoverable_credentials: u64,
}

impl DeviceInfo {
    pub fn parse(cbor: &[u8]) -> Result<Self, Error> {
        let v = Value::parse(cbor)
            .map_err(|e| Error::Protocol(format!("invalid getInfo CBOR: {e:?}")))?;
        let strings = |key: i64| -> Vec<String> {
            v.get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|x| x.as_text().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let u64s = |key: i64| -> Vec<u64> {
            v.get(key)
                .and_then(Value::as_array)
                .map(|items| items.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default()
        };
        let u64_or = |key: i64| -> u64 { v.get(key).and_then(Value::as_u64).unwrap_or(0) };

        let mut options = BTreeMap::new();
        if let Some(Value::Map(entries)) = v.get(4) {
            for (k, val) in entries {
                if let (Some(name), Some(enabled)) = (k.as_text(), val.as_bool()) {
                    options.insert(name.to_string(), enabled);
                }
            }
        }

        let mut algorithms = Vec::new();
        if let Some(Value::Array(params)) = v.get(10) {
            for p in params {
                let ty = p.get_text("type").and_then(Value::as_text).unwrap_or("?");
                let alg = p.get_text("alg").and_then(Value::as_i64).unwrap_or(0);
                let name = match alg {
                    -7 => "ES256",
                    -8 => "EdDSA",
                    -257 => "RS256",
                    _ => "unknown",
                };
                algorithms.push(format!("{ty}/{name}({alg})"));
            }
        }

        Ok(Self {
            versions: strings(1),
            extensions: strings(2),
            aaguid: v
                .get(3)
                .and_then(Value::as_bytes)
                .map(hex::encode)
                .unwrap_or_default(),
            options,
            max_msg_size: u64_or(5),
            pin_uv_auth_protocols: u64s(6),
            max_credential_count_in_list: u64_or(7),
            max_credential_id_length: u64_or(8),
            transports: strings(9),
            algorithms,
            // Key numbers per CTAP 2.1 Proposed Standard (2021-06-15).
            min_pin_length: u64_or(0x0D),
            firmware_version: u64_or(0x0E),
            remaining_discoverable_credentials: u64_or(0x14),
        })
    }

    /// AAGUID decoded as printable ASCII when possible.
    pub fn aaguid_ascii(&self) -> Option<String> {
        let bytes = hex::decode(&self.aaguid).ok()?;
        if bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            Some(String::from_utf8_lossy(&bytes).to_string())
        } else {
            None
        }
    }
}

//! Kyoto Tycoon Binary Protocol (`kt`) wire payload builder.
//!
//! Standard: Kyoto Tycoon Binary Wire Protocol.

use crate::ast::KtSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `kt` wire payload from `spec` and `payload_bytes`.
pub fn build_kt_payload(
    _ctx: &WireContext<'_>,
    spec: &KtSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut magic = 0xB1u8;
    if spec.replication {
        magic = 0xB1;
    }
    if spec.playscript {
        magic = 0xB4;
    }
    if spec.setbulk {
        magic = 0xB8;
    }
    if spec.removebulk {
        magic = 0xB9;
    }
    if spec.getbulk {
        magic = 0xBA;
    }
    if let Some(m) = spec.magic {
        magic = m;
    }
    let flags = spec.flags.unwrap_or(0);
    let ts = spec.ts.unwrap_or(0);
    let sid = spec.sid.unwrap_or(0);

    let mut body = Vec::with_capacity(17 + payload_bytes.len());
    body.push(magic);
    body.extend_from_slice(&flags.to_be_bytes());
    body.extend_from_slice(&ts.to_be_bytes());
    body.extend_from_slice(&sid.to_be_bytes());
    if spec.key.is_some() || spec.value.is_some() {
        let k = spec.key.unwrap_or("");
        let v = spec.value.unwrap_or("");
        body.extend_from_slice(&(k.len() as u32).to_be_bytes());
        body.extend_from_slice(&(v.len() as u32).to_be_bytes());
        body.extend_from_slice(k.as_bytes());
        body.extend_from_slice(v.as_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

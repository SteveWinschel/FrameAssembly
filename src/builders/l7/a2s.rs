//! Valve Source Engine Query (A2S) (`a2s`) Layer 7 wire payload builder.
//!
//! Standard: Valve Developer Wiki Server Queries (<https://developer.valvesoftware.com/wiki/Server_queries>).

use alloc::vec::Vec;

use crate::ast::A2sSpec;
use crate::builders::WireContext;

/// Builds an `a2s` wire payload from `spec` and `payload_bytes`.
pub fn build_a2s_payload(
    _ctx: &WireContext<'_>,
    spec: &A2sSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pkttype = spec.pkttype.unwrap_or(0x54);
    let mut out = Vec::with_capacity(64 + payload_bytes.len());
    out.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, pkttype]);
    match pkttype {
        0x54 => {
            let q = spec.payloadstr.unwrap_or("Source Engine Query");
            out.extend_from_slice(q.as_bytes());
            out.push(0x00);
            if let Some(ch) = spec.challenge {
                out.extend_from_slice(&ch.to_le_bytes());
            }
        }
        0x55 | 0x56 => {
            out.extend_from_slice(&spec.challenge.unwrap_or(-1).to_le_bytes());
        }
        0x49 => {
            out.push(spec.protocol.unwrap_or(17));
            out.extend_from_slice(spec.hostname.unwrap_or("").as_bytes());
            out.push(0x00);
            out.extend_from_slice(spec.mapname.unwrap_or("").as_bytes());
            out.push(0x00);
            out.push(spec.players.unwrap_or(0));
            out.push(spec.maxplayers.unwrap_or(0));
        }
        0x41 => {
            out.extend_from_slice(&spec.challenge.unwrap_or(-1).to_le_bytes());
        }
        _ => {}
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

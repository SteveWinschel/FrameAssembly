//! Apple Network-MIDI Session Protocol (RTP-MIDI) (`applemidi`) wire payload builder.
//!
//! Standard: AppleMIDI / RFC 6295 (UDP `5004`/`5005`, signature `0xFFFF`).

use crate::ast::ApplemidiSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Maps an AppleMIDI command keyword to its 2-byte uppercase ASCII tag.
fn cmd_bytes(val: &str) -> [u8; 2] {
    match val {
        "in" => *b"IN",
        "ok" => *b"OK",
        "no" => *b"NO",
        "by" => *b"BY",
        "ck" => *b"CK",
        "rs" => *b"RS",
        _ => *b"IN",
    }
}

/// Builds an `applemidi` wire payload from `spec` and `payload_bytes`.
pub fn build_applemidi_payload(
    _ctx: &WireContext<'_>,
    spec: &ApplemidiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cmd = cmd_bytes(spec.cmd.unwrap_or("in"));
    let ssrc = spec.ssrc.unwrap_or(0xAABB_CCDD);
    let mut out = Vec::with_capacity(40 + payload_bytes.len());
    out.extend_from_slice(&[0xFF, 0xFF]);
    out.extend_from_slice(&cmd);
    match &cmd {
        b"CK" => {
            out.extend_from_slice(&ssrc.to_be_bytes());
            out.push(spec.count.unwrap_or(0));
            out.extend_from_slice(&[0x00, 0x00, 0x00]);
            out.extend_from_slice(&spec.ts1.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&spec.ts2.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&spec.ts3.unwrap_or(0).to_be_bytes());
        }
        b"RS" => {
            out.extend_from_slice(&ssrc.to_be_bytes());
            out.extend_from_slice(&spec.rseqno.unwrap_or(0).to_be_bytes());
        }
        _ => {
            out.extend_from_slice(&spec.version.unwrap_or(2).to_be_bytes());
            out.extend_from_slice(&spec.token.unwrap_or(0x1234_5678).to_be_bytes());
            out.extend_from_slice(&ssrc.to_be_bytes());
            if matches!(&cmd, b"IN" | b"OK" | b"NO") {
                out.extend_from_slice(spec.name.unwrap_or("FA").as_bytes());
                out.push(0x00);
            }
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}

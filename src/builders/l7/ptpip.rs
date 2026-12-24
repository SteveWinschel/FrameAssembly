//! Picture Transfer Protocol over IP (PTP/IP) (`ptpip`) wire payload builder.
//!
//! Standard: CIPA DC-005 (TCP `15740`).

use crate::ast::PtpipSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default 16-byte initiator GUID (`01` repeated).
const DEFAULT_GUID: &[u8; 16] = &[0x01; 16];

/// Parses a PTP/IP packet type keyword or numeric `u32`.
fn parse_pkttype(val: &str) -> u32 {
    match val {
        "initcmdreq" => 1,
        "initcmdack" => 2,
        "initevtreq" => 3,
        "initevtack" => 4,
        "initfail" => 5,
        "cmdreq" => 6,
        "cmdresp" => 7,
        "event" => 8,
        "startdata" => 9,
        "data" => 10,
        "enddata" => 12,
        "proberesp" => 14,
        other => other.parse::<u32>().unwrap_or(1),
    }
}

/// Encodes `text` as NUL-terminated UTF-16LE into `out`.
fn push_utf16le_z(out: &mut Vec<u8>, text: &str) {
    for ch in text.encode_utf16() {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    out.extend_from_slice(&[0x00, 0x00]);
}

/// Builds a `ptpip` wire payload from `spec` and `payload_bytes`.
pub fn build_ptpip_payload(
    _ctx: &WireContext<'_>,
    spec: &PtpipSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pkttype = spec.pkttype.map_or(1, parse_pkttype);
    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(32 + data.len());
    match pkttype {
        1 => {
            let mut guid = *DEFAULT_GUID;
            if let Some(g) = spec.guid.as_deref() {
                for (i, b) in g.iter().take(16).enumerate() {
                    guid[i] = *b;
                }
            }
            body.extend_from_slice(&guid);
            push_utf16le_z(&mut body, spec.hostname.unwrap_or("FA"));
            body.extend_from_slice(&spec.version.unwrap_or(0x0001_0000).to_le_bytes());
        }
        2 => {
            body.extend_from_slice(&spec.connnum.unwrap_or(1).to_le_bytes());
            let mut guid = *DEFAULT_GUID;
            if let Some(g) = spec.guid.as_deref() {
                for (i, b) in g.iter().take(16).enumerate() {
                    guid[i] = *b;
                }
            }
            body.extend_from_slice(&guid);
            push_utf16le_z(&mut body, spec.hostname.unwrap_or("FA"));
            body.extend_from_slice(&spec.version.unwrap_or(0x0001_0000).to_le_bytes());
        }
        3 => {
            body.extend_from_slice(&spec.connnum.unwrap_or(1).to_le_bytes());
        }
        6 => {
            body.extend_from_slice(&spec.dataphase.unwrap_or(1).to_le_bytes());
            body.extend_from_slice(&spec.opcode.unwrap_or(0x1001).to_le_bytes());
            body.extend_from_slice(&spec.txid.unwrap_or(1).to_le_bytes());
            body.extend_from_slice(data);
        }
        7 => {
            body.extend_from_slice(&spec.opcode.unwrap_or(0x2001).to_le_bytes());
            body.extend_from_slice(&spec.txid.unwrap_or(1).to_le_bytes());
            body.extend_from_slice(data);
        }
        _ => {
            body.extend_from_slice(&spec.sessionid.unwrap_or(1).to_le_bytes());
            body.extend_from_slice(data);
        }
    }

    let total_len = 8usize.saturating_add(body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize + payload_bytes.len());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&pkttype.to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}

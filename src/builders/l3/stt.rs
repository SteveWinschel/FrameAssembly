//! Stateless Transport Tunneling (STT) (`stt`) Layer 3 wire payload builder.
//!
//! Standard: draft-davie-stt-08 (IANA TCP 7471).

use alloc::vec::Vec;

use crate::ast::SttSpec;
use crate::builders::WireContext;

/// Default zero-modifier `stt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x02, 0x00, 0x22, 0x00, 0x00, 0x05, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x01, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x02,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xCE, 0x0A, 0x00,
    0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `stt` wire payload from `spec` and `payload_bytes`.
pub fn build_stt_payload(_ctx: &WireContext<'_>, spec: &SttSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(0);
    let sttflags = spec.sttflags.unwrap_or(2);
    let l4offset = spec.l4offset.unwrap_or(0x0022);
    let sttmss = spec.sttmss.unwrap_or(1460);
    let sttvlan = spec.sttvlan.unwrap_or(0) & 0x0FFF;
    let sttpcp = u16::from(spec.sttpcp.unwrap_or(0) & 0x07);
    let tci = (sttpcp << 13) | sttvlan;
    let contextid = spec.contextid.unwrap_or(1);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.push(version);
    body.push(sttflags);
    body.extend_from_slice(&l4offset.to_be_bytes());
    body.extend_from_slice(&[0u8; 2]);
    body.extend_from_slice(&sttmss.to_be_bytes());
    body.extend_from_slice(&tci.to_be_bytes());
    body.extend_from_slice(&contextid.to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[18..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

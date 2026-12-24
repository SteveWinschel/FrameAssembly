//! MTP2 Peer-to-Peer Adaptation Layer (`m2pa`) wire payload builder.
//!
//! Standard: RFC 4165.

use crate::ast::M2paSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `m2pa` wire payload from `spec` and `payload_bytes`.
pub fn build_m2pa_payload(
    _ctx: &WireContext<'_>,
    spec: &M2paSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let msgtype = if spec.userdata {
        1u8
    } else {
        let _ = spec.linkstatus;
        2u8
    };
    let bsn = spec.bsn.unwrap_or(0x00FF_FFFF) & 0x00FF_FFFF;
    let fsn = spec.fsn.unwrap_or(0x00FF_FFFF) & 0x00FF_FFFF;
    let mut state = 4u32;
    if spec.alignment {
        state = 1;
    }
    if spec.provingnormal {
        state = 2;
    }
    if spec.provingemergency {
        state = 3;
    }
    if spec.ready {
        state = 4;
    }
    if spec.procoutage {
        state = 5;
    }
    if spec.procrecovered {
        state = 6;
    }
    if spec.busy {
        state = 7;
    }
    if spec.oos {
        state = 9;
    }
    if let Some(sc) = spec.statuscode {
        state = sc;
    }

    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.extend_from_slice(&[version, 0x00, 0x0b, msgtype, 0, 0, 0, 0]);
    body.extend_from_slice(&bsn.to_be_bytes());
    body.extend_from_slice(&fsn.to_be_bytes());
    if msgtype == 1 {
        body.push(spec.priority.unwrap_or(0) & 0x03);
    } else {
        body.extend_from_slice(&state.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[4..8].copy_from_slice(&total.to_be_bytes());
    body
}

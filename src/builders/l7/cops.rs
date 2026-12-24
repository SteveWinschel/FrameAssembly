//! Common Open Policy Service (`cops`) wire payload builder.
//!
//! Standard: RFC 2748.

use crate::ast::CopsSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `cops` wire payload from `spec` and `payload_bytes`.
pub fn build_cops_payload(
    _ctx: &WireContext<'_>,
    spec: &CopsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let flags = spec.flags.unwrap_or(0) & 0x0F;
    let mut opcode = 9u8;
    if spec.req {
        opcode = 1;
    }
    if spec.dec {
        opcode = 2;
    }
    if spec.rpt {
        opcode = 3;
    }
    if spec.drq {
        opcode = 4;
    }
    if spec.ssq {
        opcode = 5;
    }
    if spec.opn {
        opcode = 6;
    }
    if spec.cat {
        opcode = 7;
    }
    if spec.cc {
        opcode = 8;
    }
    if spec.ka {
        opcode = 9;
    }
    if spec.ssc {
        opcode = 10;
    }
    if let Some(op) = spec.opcode {
        opcode = op;
    }
    let clienttype = spec.clienttype.unwrap_or(0);

    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push((version << 4) | flags);
    body.push(opcode);
    body.extend_from_slice(&clienttype.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[4..8].copy_from_slice(&total.to_be_bytes());
    body
}

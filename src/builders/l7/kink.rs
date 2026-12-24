//! Kerberized Internet Negotiation of Keys (`kink`) wire payload builder.
//!
//! Standard: RFC 4430.

use crate::ast::KinkSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `kink` wire payload from `spec` and `payload_bytes`.
pub fn build_kink_payload(
    _ctx: &WireContext<'_>,
    spec: &KinkSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = 1u8;
    if spec.delete {
        msgtype = 2;
    }
    if spec.reply {
        msgtype = 3;
    }
    if spec.getsym {
        msgtype = 4;
    }
    if spec.ackmsg {
        msgtype = 5;
    }
    if spec.status {
        msgtype = 6;
    }
    if spec.create {
        msgtype = 1;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    let version = spec.version.unwrap_or(1) & 0x0F;
    let doi = spec.doi.unwrap_or(1);
    let xid = spec.xid.unwrap_or(1);
    let nextpayload = spec.nextpayload.unwrap_or(0);
    let ackb = u8::from(spec.ackreq) << 7;

    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[msgtype, version << 4, 0, 0]);
    body.extend_from_slice(&doi.to_be_bytes());
    body.extend_from_slice(&xid.to_be_bytes());
    body.extend_from_slice(&[nextpayload, ackb, 0x00, 0x00]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len().min(usize::from(u16::MAX)) as u16;
    body[2..4].copy_from_slice(&total.to_be_bytes());
    body
}

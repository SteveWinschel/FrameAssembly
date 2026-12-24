//! Exterior Gateway Protocol (EGP) (`egp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 888 / RFC 904 (IANA 8).

use alloc::vec::Vec;

use crate::ast::EgpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Builds a `egp` wire payload from `spec` and `payload_bytes`.
pub fn build_egp_payload(_ctx: &WireContext<'_>, spec: &EgpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let mtype = spec.mtype.unwrap_or(5);
    let code = spec.code.unwrap_or(0);
    let status = spec.status.unwrap_or(0);
    let asnum = spec.asnum.unwrap_or(65001);
    let seqnum = spec.seqnum.unwrap_or(1);
    let egpdata = spec.egpdata.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(10 + egpdata.len() + payload_bytes.len());
    body.push(version);
    body.push(mtype);
    body.push(code);
    body.push(status);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&asnum.to_be_bytes());
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(egpdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let csum = match spec.checksum {
        Some(c) if c != 0 => c,
        _ => internet_checksum(&body),
    };
    body[4..6].copy_from_slice(&csum.to_be_bytes());
    body
}

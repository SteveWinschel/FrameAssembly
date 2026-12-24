//! Pragmatic General Multicast (PGM) (`pgm`) wire builder.
//!
//! Standard: RFC 3208.

use crate::ast::PgmSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `pgm` wire payload from `spec` and `payload_bytes`.
pub fn build_pgm_payload(_ctx: &WireContext<'_>, spec: &PgmSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let sport = spec.sport.unwrap_or(12345);
    let dport = spec.dport.unwrap_or(5000);
    let mut msgtype = spec.msgtype.unwrap_or(0);
    if spec.spm == Some(true) {
        msgtype = 0;
    }
    if spec.odata == Some(true) {
        msgtype = 4;
    }
    if spec.rdata == Some(true) {
        msgtype = 5;
    }
    if spec.nak == Some(true) {
        msgtype = 8;
    }
    if spec.ncf == Some(true) {
        msgtype = 10;
    }
    let optflags = spec.optflags.unwrap_or(0);
    let tsdu = spec.tsdu.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let trail = spec.trail.unwrap_or(0);
    let lead = spec.lead.unwrap_or(1);
    let mut body = Vec::with_capacity(36 + payload_bytes.len());
    body.extend_from_slice(&sport.to_be_bytes());
    body.extend_from_slice(&dport.to_be_bytes());
    body.push(msgtype);
    body.push(optflags);
    body.extend_from_slice(&[0, 0]);
    if let Some(g) = spec.gsi.as_deref() {
        for i in 0..6 {
            body.push(g.get(i).copied().unwrap_or(0));
        }
    } else {
        body.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    }
    body.extend_from_slice(&tsdu.to_be_bytes());
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&trail.to_be_bytes());
    body.extend_from_slice(&lead.to_be_bytes());
    body.extend_from_slice(&[10, 0, 0, 1, 0, 0, 0, 0]);
    let mut all_for_csum = Vec::with_capacity(body.len() + payload_bytes.len());
    all_for_csum.extend_from_slice(&body);
    all_for_csum.extend_from_slice(payload_bytes);
    let csum = spec
        .checksum
        .unwrap_or_else(|| crate::builders::carriers::internet_checksum(&all_for_csum));
    body[6..8].copy_from_slice(&csum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

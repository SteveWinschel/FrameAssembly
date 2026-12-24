//! Xpress Transport Protocol 4.0 (XTP) (`xtp`) wire builder.
//!
//! Standard: XTP Forum Specification Rev 4.0 (IANA IP Proto 36).

use crate::ast::XtpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `xtp` wire payload from `spec` and `payload_bytes`.
pub fn build_xtp_payload(_ctx: &WireContext<'_>, spec: &XtpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let key = spec.key.unwrap_or(1);
    let mut cmd = spec.cmd.unwrap_or(1);
    if let Some(p) = spec.ptype {
        cmd = (cmd & !0x0F) | u32::from(p & 0x0F);
    }
    if spec.first == Some(true) {
        cmd &= !0x0F;
    }
    if spec.data == Some(true) {
        cmd = (cmd & !0x0F) | 1;
    }
    if spec.cntl == Some(true) {
        cmd = (cmd & !0x0F) | 2;
    }
    if spec.sreq == Some(true) {
        cmd |= 0x40;
    }
    if spec.dreq == Some(true) {
        cmd |= 0x20;
    }
    let dlen = spec.dlen.unwrap_or(0);
    let sort = spec.sort.unwrap_or(0);
    let sync = spec.sync.unwrap_or(1);
    let seqno = spec.seqno.unwrap_or(0);
    let mut body = Vec::with_capacity(36 + payload_bytes.len());
    body.extend_from_slice(&key.to_be_bytes());
    body.extend_from_slice(&cmd.to_be_bytes());
    body.extend_from_slice(&dlen.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&sort.to_be_bytes());
    body.extend_from_slice(&sync.to_be_bytes());
    body.extend_from_slice(&seqno.to_be_bytes());
    let csum = spec
        .checksum
        .unwrap_or_else(|| u32::from(crate::builders::carriers::internet_checksum(&body)));
    body[16..20].copy_from_slice(&csum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

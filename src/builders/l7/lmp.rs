//! Link Management Protocol (`lmp`) wire payload builder.
//!
//! Standard: RFC 4204.

use crate::ast::LmpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `lmp` wire payload from `spec` and `payload_bytes`.
pub fn build_lmp_payload(_ctx: &WireContext<'_>, spec: &LmpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let flags = spec.flags.unwrap_or(0);
    let mut msgtype = 7u8;
    if spec.config {
        msgtype = 1;
    }
    if spec.configack {
        msgtype = 2;
    }
    if spec.confignack {
        msgtype = 3;
    }
    if spec.beginverify {
        msgtype = 5;
    }
    if spec.endverify {
        msgtype = 6;
    }
    if spec.hello {
        msgtype = 7;
    }
    if spec.linksummary {
        msgtype = 13;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }
    let txseq = spec.txseq.unwrap_or(1);
    let rcvseq = spec.rcvseq.unwrap_or(1);

    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.extend_from_slice(&[version << 4, flags, 0x00, msgtype, 0, 0, 0x00, 0x00]);
    body.extend_from_slice(&[0x00, 0x04, 0x00, 0x0c]);
    body.extend_from_slice(&txseq.to_be_bytes());
    body.extend_from_slice(&rcvseq.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len().min(usize::from(u16::MAX)) as u16;
    body[4..6].copy_from_slice(&total.to_be_bytes());
    body
}

//! IP Device Control (SS7 over IP) (`ipdc`) wire payload builder.
//!
//! Standard: Bellcore/Telcordia IPDC.

use crate::ast::IpdcSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ipdc` wire payload from `spec` and `payload_bytes`.
pub fn build_ipdc_payload(
    _ctx: &WireContext<'_>,
    spec: &IpdcSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let protid = spec.protid.unwrap_or(0);
    let version = spec.version.unwrap_or(0);
    let recvseq = spec.recvseq.unwrap_or(0);
    let sendseq = spec.sendseq.unwrap_or(0);
    let mut msgcode = 0u16;
    if spec.keepalive {
        msgcode = 0x0001;
    }
    if spec.arq {
        msgcode = 0x0010;
    }
    if spec.rel {
        msgcode = 0x0020;
    }
    if let Some(mc) = spec.msgcode {
        msgcode = mc;
    }

    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, protid, version, recvseq, sendseq]);
    body.extend_from_slice(&msgcode.to_be_bytes());
    if let Some(tid) = spec.transid
        && tid != 0
    {
        body.extend_from_slice(&tid.to_be_bytes());
    }
    if let Some(ref tags) = spec.tags {
        body.extend_from_slice(tags);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let plen = (body.len() - 2).min(usize::from(u16::MAX)) as u16;
    body[0..2].copy_from_slice(&plen.to_be_bytes());
    body
}

//! China Mobile Point-to-Point SMS Protocol (CMPP) (`cmpp`) wire builder.
//!
//! Standard: China Mobile CMPP v2.0/v3.0 (TCP 7890).

use crate::ast::CmppSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `cmpp` wire payload from `spec` and `payload_bytes`.
pub fn build_cmpp_payload(
    _ctx: &WireContext<'_>,
    spec: &CmppSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut cmdid = spec.commandid.unwrap_or(8);
    if spec.connect == Some(true) {
        cmdid = 1;
    }
    if spec.terminate == Some(true) {
        cmdid = 2;
    }
    if spec.submit == Some(true) {
        cmdid = 4;
    }
    if spec.deliver == Some(true) {
        cmdid = 5;
    }
    if spec.activetest == Some(true) {
        cmdid = 8;
    }
    let seqid = spec.seqid.unwrap_or(1);
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&cmdid.to_be_bytes());
    body.extend_from_slice(&seqid.to_be_bytes());
    if cmdid == 1 && (spec.srcaddr.is_some() || spec.version.is_some()) {
        let sa = spec.srcaddr.unwrap_or("").as_bytes();
        for i in 0..6 {
            body.push(sa.get(i).copied().unwrap_or(0));
        }
        body.extend_from_slice(&[0u8; 16]);
        body.push(spec.version.unwrap_or(0x20));
        body.extend_from_slice(&[0, 0, 0, 0]);
    } else if (cmdid == 4 || cmdid == 5)
        && (spec.serviceid.is_some() || spec.content.is_some() || spec.srcaddr.is_some())
    {
        let sid = spec.serviceid.unwrap_or("").as_bytes();
        for i in 0..10 {
            body.push(sid.get(i).copied().unwrap_or(0));
        }
        let sa = spec.srcaddr.unwrap_or("").as_bytes();
        for i in 0..6 {
            body.push(sa.get(i).copied().unwrap_or(0));
        }
        let msg = spec.content.unwrap_or("").as_bytes();
        body.push(msg.len() as u8);
        body.extend_from_slice(msg);
    }
    let totallen = spec.totallen.unwrap_or(body.len() as u32);
    body[0..4].copy_from_slice(&totallen.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

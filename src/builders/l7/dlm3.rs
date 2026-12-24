//! Linux Distributed Lock Manager v3 (`dlm3`) wire payload builder.
//!
//! Standard: Linux Kernel DLM v3 (TCP/SCTP 21064).

use alloc::vec::Vec;

use crate::ast::Dlm3Spec;
use crate::builders::WireContext;

/// Builds a `dlm3` wire payload from `spec` and `payload_bytes`.
pub fn build_dlm3_payload(
    _ctx: &WireContext<'_>,
    spec: &Dlm3Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let majorver = spec.majorver.unwrap_or(3);
    let minorver = spec.minorver.unwrap_or(0);
    let lockspace = spec.lockspace.unwrap_or(1);
    let nodeid = spec.nodeid.unwrap_or(1);
    let cmd = spec.cmd.unwrap_or(1);
    let pad = spec.pad.unwrap_or(0);
    let msgtype = spec.msgtype.unwrap_or(1);
    let dstnodeid = spec.dstnodeid.unwrap_or(2);
    let pid = spec.pid.unwrap_or(0);
    let lkid = spec.lkid.unwrap_or(0);
    let remid = spec.remid.unwrap_or(0);
    let extra = spec.body.as_deref().unwrap_or(&[]);

    let has_msg =
        msgtype != 1 || dstnodeid != 2 || pid != 0 || lkid != 0 || remid != 0 || !extra.is_empty();
    let h_length = u16::try_from(if has_msg { 36 + extra.len() } else { 16 }).unwrap_or(u16::MAX);

    let mut body = Vec::with_capacity(usize::from(h_length) + payload_bytes.len());
    body.extend_from_slice(&minorver.to_le_bytes());
    body.extend_from_slice(&majorver.to_le_bytes());
    body.extend_from_slice(&lockspace.to_le_bytes());
    body.extend_from_slice(&nodeid.to_le_bytes());
    body.extend_from_slice(&h_length.to_le_bytes());
    body.push(cmd);
    body.push(pad);

    if has_msg {
        body.extend_from_slice(&msgtype.to_le_bytes());
        body.extend_from_slice(&dstnodeid.to_le_bytes());
        body.extend_from_slice(&pid.to_le_bytes());
        body.extend_from_slice(&lkid.to_le_bytes());
        body.extend_from_slice(&remid.to_le_bytes());
        body.extend_from_slice(extra);
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

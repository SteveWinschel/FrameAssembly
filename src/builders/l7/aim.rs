//! AOL Instant Messenger (OSCAR/FLAP) (`aim`) Layer 7 wire payload builder.
//!
//! Standard: OSCAR / FLAP Protocol (TCP 5190).

use alloc::vec::Vec;

use crate::ast::AimSpec;
use crate::builders::WireContext;

/// Builds an `aim` wire payload from `spec` and `payload_bytes`.
pub fn build_aim_payload(_ctx: &WireContext<'_>, spec: &AimSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let cmdstart = spec.cmdstart.unwrap_or(0x2A);
    let channel = spec.channel.unwrap_or(1);
    let seqno = spec.seqno.unwrap_or(0);
    let body_data = spec.body.as_deref().unwrap_or(&[]);
    let use_ver = channel == 1 && body_data.is_empty();
    let datalen = spec.datalen.unwrap_or_else(|| {
        if use_ver {
            4
        } else {
            u16::try_from(body_data.len()).unwrap_or(u16::MAX)
        }
    });

    let mut out = Vec::with_capacity(10 + body_data.len() + payload_bytes.len());
    out.push(cmdstart);
    out.push(channel);
    out.extend_from_slice(&seqno.to_be_bytes());
    out.extend_from_slice(&datalen.to_be_bytes());
    if use_ver {
        out.extend_from_slice(&spec.version.unwrap_or(1).to_be_bytes());
    } else {
        out.extend_from_slice(body_data);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

//! IPDR/SP Streaming Protocol (`ipdr`) wire payload builder.
//!
//! Standard: TM Forum IPDR/SP 2.0.

use crate::ast::IpdrSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ipdr` wire payload from `spec` and `payload_bytes`.
pub fn build_ipdr_payload(
    _ctx: &WireContext<'_>,
    spec: &IpdrSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let mut msgid = 0x40u8;
    if spec.connect {
        msgid = 0x05;
    }
    if spec.connectresp {
        msgid = 0x06;
    }
    if spec.disconnect {
        msgid = 0x07;
    }
    if spec.sessionstart {
        msgid = 0x08;
    }
    if spec.sessionstop {
        msgid = 0x09;
    }
    if spec.template {
        msgid = 0x10;
    }
    if spec.dataack {
        msgid = 0x21;
    }
    if spec.keepalive {
        msgid = 0x40;
    }
    if let Some(m) = spec.msgid {
        msgid = m;
    }
    let sessionid = spec.sessionid.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);

    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.extend_from_slice(&[version, msgid, sessionid, flags, 0, 0, 0, 0]);
    if let Some(ref b) = spec.body {
        body.extend_from_slice(b);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[4..8].copy_from_slice(&total.to_be_bytes());
    body
}

//! Low-Level Reader Protocol (`llrp`) wire payload builder.
//!
//! Standard: GS1 EPCglobal LLRP v1.0.1.

use crate::ast::LlrpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `llrp` wire payload from `spec` and `payload_bytes`.
pub fn build_llrp_payload(
    _ctx: &WireContext<'_>,
    spec: &LlrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x07;
    let mut msgtype = 62u16;
    if spec.getreadercaps {
        msgtype = 1;
    }
    if spec.getreaderconf {
        msgtype = 2;
    }
    if spec.setreaderconf {
        msgtype = 3;
    }
    if spec.addrospec {
        msgtype = 20;
    }
    if spec.startrospec {
        msgtype = 22;
    }
    if spec.stoprospec {
        msgtype = 23;
    }
    if spec.enablerospec {
        msgtype = 24;
    }
    if spec.roaccessrpt {
        msgtype = 61;
    }
    if spec.keepalive {
        msgtype = 62;
    }
    if spec.readernotify {
        msgtype = 63;
    }
    if spec.keepaliveack {
        msgtype = 72;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m & 0x03FF;
    }
    let msgid = spec.msgid.unwrap_or(1);

    let mut body = Vec::with_capacity(10 + payload_bytes.len());
    body.push((version << 2) | ((msgtype >> 8) as u8 & 0x03));
    body.push((msgtype & 0xFF) as u8);
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&msgid.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[2..6].copy_from_slice(&total.to_be_bytes());
    body
}

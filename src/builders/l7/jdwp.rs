//! Java Debug Wire Protocol (`jdwp`) wire payload builder.
//!
//! Standard: Oracle JDWP Spec.

use crate::ast::JdwpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default zero-modifier `jdwp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = b"JDWP-Handshake";

/// Builds a `jdwp` wire payload from `spec` and `payload_bytes`.
pub fn build_jdwp_payload(
    _ctx: &WireContext<'_>,
    spec: &JdwpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let is_cmd = spec.cmdpkt || spec.versioncmd || spec.cmdset.is_some() || spec.cmd.is_some();
    let is_reply = spec.replypkt || spec.errcode.is_some();
    if spec.handshake
        || (!is_cmd
            && !is_reply
            && spec.id.is_none()
            && spec.flags.is_none()
            && spec.data.is_none())
    {
        let mut out = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        out.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }
    let id = spec.id.unwrap_or(1);
    let mut flags = spec.flags.unwrap_or(0);
    if is_reply {
        flags |= 0x80;
    }
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(&id.to_be_bytes());
    body.push(flags);
    if is_reply {
        body.extend_from_slice(&spec.errcode.unwrap_or(0).to_be_bytes());
    } else {
        body.push(spec.cmdset.unwrap_or(1));
        body.push(spec.cmd.unwrap_or(1));
    }
    if let Some(ref d) = spec.data {
        body.extend_from_slice(d);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[0..4].copy_from_slice(&total.to_be_bytes());
    body
}

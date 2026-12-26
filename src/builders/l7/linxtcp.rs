//! ENEA LINX over TCP (`linxtcp`) Layer 7 wire payload builder.
//!
//! Standard: ENEA LINX Open-Source IPC Protocol over TCP (BSD/GPL).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::LinxtcpSpec;
use crate::builders::WireContext;

/// Builds a `linxtcp` wire payload from `spec` and `payload_bytes`.
pub fn build_linxtcp_payload(
    _ctx: &WireContext<'_>,
    spec: &LinxtcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let oob = u8::try_from(spec.oob.unwrap_or(0).min(1)).unwrap_or(0);
    let msgtype = u8::try_from(spec.msgtype.unwrap_or(0)).unwrap_or(0);
    let version = spec.version.unwrap_or(1);
    let srcaddr = spec.srcaddr.unwrap_or(0);
    let dstaddr = spec.dstaddr.unwrap_or(0);

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.push(oob);
    out.push(msgtype);
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&srcaddr.to_be_bytes());
    out.extend_from_slice(&dstaddr.to_be_bytes());
    if let Some(raw_name) = spec.rlnhname {
        let dec =
            crate::parser::unescape_string(raw_name).unwrap_or_else(|_| String::from(raw_name));
        let bytes = dec.as_bytes();
        let len = bytes.len().min(255);
        out.push(u8::try_from(len).unwrap_or(255));
        out.extend_from_slice(&bytes[..len]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

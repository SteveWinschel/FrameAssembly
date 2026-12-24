//! Harman HiQnet Control (`hiqnet`) wire payload builder.
//!
//! Standard: HARMAN HiQnet Protocol.

use crate::ast::HiqnetSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Copies or pads an address slice to 6 bytes.
fn addr6(src: Option<&[u8]>, default: [u8; 6]) -> [u8; 6] {
    match src {
        Some(s) if s.len() >= 6 => [s[0], s[1], s[2], s[3], s[4], s[5]],
        Some(s) => {
            let mut out = [0u8; 6];
            out[..s.len()].copy_from_slice(s);
            out
        }
        None => default,
    }
}

/// Builds a `hiqnet` wire payload from `spec` and `payload_bytes`.
pub fn build_hiqnet_payload(
    _ctx: &WireContext<'_>,
    spec: &HiqnetSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let mut msgid = 0x0008u16;
    if spec.discoinfo {
        msgid = 0x0000;
    }
    if spec.reqaddr {
        msgid = 0x0004;
    }
    if spec.hello {
        msgid = 0x0008;
    }
    if spec.multiparamset {
        msgid = 0x0100;
    }
    if spec.multiparamget {
        msgid = 0x0103;
    }
    if let Some(m) = spec.msgid {
        msgid = m;
    }
    let flags = spec.flags.unwrap_or(0);
    let hops = spec.hops.unwrap_or(5);
    let seqnum = spec.seqnum.unwrap_or(1);
    let src = addr6(
        spec.srcaddr.as_deref(),
        [0x00, 0x01, 0x00, 0x00, 0x00, 0x01],
    );
    let dst = addr6(
        spec.dstaddr.as_deref(),
        [0x00, 0x02, 0x00, 0x00, 0x00, 0x01],
    );

    let mut body = Vec::with_capacity(37 + payload_bytes.len());
    body.extend_from_slice(&[version, 0x19, 0, 0, 0, 0]);
    body.extend_from_slice(&src);
    body.extend_from_slice(&dst);
    body.extend_from_slice(&msgid.to_be_bytes());
    body.extend_from_slice(&flags.to_be_bytes());
    body.push(hops);
    body.extend_from_slice(&seqnum.to_be_bytes());
    if let Some(ref b) = spec.body {
        body.extend_from_slice(b);
    } else if payload_bytes.is_empty() {
        body.resize(37, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len() as u32;
    body[2..6].copy_from_slice(&total.to_be_bytes());
    body
}

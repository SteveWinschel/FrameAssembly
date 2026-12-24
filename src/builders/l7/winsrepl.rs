//! Microsoft WINS Replication Protocol (WINS-R) (`winsrepl`) wire payload builder.
//!
//! Standard: Microsoft MS-WINSRA (TCP 42).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::WinsreplSpec;
use crate::builders::WireContext;

/// Default zero-modifier `winsrepl` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `winsrepl` wire payload from `spec` and `payload_bytes`.
pub fn build_winsrepl_payload(
    _ctx: &WireContext<'_>,
    spec: &WinsreplSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == WinsreplSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let has_ext = spec.minorver.is_some()
        || spec.majorver.is_some()
        || spec.repmsg.is_some()
        || spec.ownerip.is_some()
        || spec.maxver.is_some()
        || spec.minver.is_some()
        || spec.nbname.is_some()
        || spec.recordip.is_some();

    let mut ext = Vec::new();
    if has_ext {
        let owner = match spec.ownerip {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => [10, 0, 0, 1],
        };
        let record = match spec.recordip {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => [10, 0, 0, 2],
        };
        let nb = spec.nbname.unwrap_or("").as_bytes();
        ext.extend_from_slice(&spec.minorver.unwrap_or(1).to_be_bytes());
        ext.extend_from_slice(&spec.majorver.unwrap_or(1).to_be_bytes());
        ext.push(spec.repmsg.unwrap_or(0));
        ext.extend_from_slice(&owner);
        ext.extend_from_slice(&spec.maxver.unwrap_or(0).to_be_bytes());
        ext.extend_from_slice(&spec.minver.unwrap_or(0).to_be_bytes());
        ext.extend_from_slice(&record);
        ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
        ext.extend_from_slice(nb);
    }

    let wrsize = spec.wrsize.unwrap_or((20 + ext.len()) as u32);
    let mut out = Vec::with_capacity(24 + ext.len() + payload_bytes.len());
    out.extend_from_slice(&wrsize.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&spec.assocctx.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.msgtype.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.wrop.unwrap_or(0x7800).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&ext);
    out.extend_from_slice(payload_bytes);
    out
}

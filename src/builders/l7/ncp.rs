//! NetWare Core Protocol (NCP over TCP) (`ncp`) wire payload builder.
//!
//! Standard: Novell NetWare Core Protocol (NCP-over-TCP, IANA 524).

use alloc::vec::Vec;

use crate::ast::NcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ncp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x44, 0x6d, 0x64, 0x54, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x10, 0x00,
    0x11, 0x11, 0x00, 0xff, 0x00, 0xff, 0x00,
];

/// Builds an `ncp` wire payload from `spec` and `payload_bytes`.
pub fn build_ncp_payload(
    _ctx: &WireContext<'_>,
    spec: &NcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NcpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let sig = if spec.magic == Some("rep") {
        b"tNcP"
    } else {
        b"DmdT"
    };
    let ncpver = spec.ncpver.unwrap_or(1);
    let replybuf = spec.replybuf.unwrap_or(4096);
    let ncptype = spec.ncptype.unwrap_or(4369);
    let ncpseq = spec.ncpseq.unwrap_or(0);
    let connlo = spec.connlo.unwrap_or(255);
    let task = spec.task.unwrap_or(0);
    let connhi = spec.connhi.unwrap_or(255);
    let func = spec.func.unwrap_or(0);
    let subfunc = spec.subfunc.unwrap_or(0);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let has_tail = subfunc != 0 || !bodyhex.is_empty();
    let total_len = 23 + if has_tail { 1 + bodyhex.len() } else { 0 };

    let mut out = Vec::with_capacity(total_len + payload_bytes.len());
    out.extend_from_slice(sig);
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(&ncpver.to_be_bytes());
    out.extend_from_slice(&replybuf.to_be_bytes());
    out.extend_from_slice(&ncptype.to_be_bytes());
    out.push(ncpseq);
    out.push(connlo);
    out.push(task);
    out.push(connhi);
    out.push(func);
    if has_tail {
        out.push(subfunc);
        out.extend_from_slice(bodyhex);
    }
    out.extend_from_slice(payload_bytes);
    out
}

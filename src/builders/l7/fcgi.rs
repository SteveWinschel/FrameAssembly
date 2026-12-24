//! FastCGI Web Server Protocol (`fcgi`) Layer 7 wire payload builder.
//!
//! Standard: FastCGI Specification v1.0 (TCP 9000).

use alloc::vec::Vec;

use crate::ast::FcgiSpec;
use crate::builders::WireContext;

/// Builds a `fcgi` wire payload from `spec` and `payload_bytes`.
pub fn build_fcgi_payload(
    _ctx: &WireContext<'_>,
    spec: &FcgiSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let rectype = spec.rectype.unwrap_or(5);
    let reqid = spec.reqid.unwrap_or(1);
    let body_data = spec.body.as_deref().unwrap_or(&[]);
    let contentlen = spec
        .contentlen
        .unwrap_or_else(|| u16::try_from(body_data.len()).unwrap_or(u16::MAX));
    let paddinglen = spec.paddinglen.unwrap_or(0);
    let reserved = spec.reserved.unwrap_or(0);

    let mut out =
        Vec::with_capacity(8 + body_data.len() + usize::from(paddinglen) + payload_bytes.len());
    out.push(version);
    out.push(rectype);
    out.extend_from_slice(&reqid.to_be_bytes());
    out.extend_from_slice(&contentlen.to_be_bytes());
    out.push(paddinglen);
    out.push(reserved);
    out.extend_from_slice(body_data);
    if paddinglen > 0 {
        out.resize(out.len() + usize::from(paddinglen), 0);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

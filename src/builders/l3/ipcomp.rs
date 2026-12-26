//! IP Payload Compression Protocol (IPComp) (`ipcomp`) wire builder.
//!
//! Standard: RFC 3173.

use crate::ast::IpcompSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ipcomp` wire payload from `spec` and `payload_bytes`.
pub fn build_ipcomp_payload(
    _ctx: &WireContext<'_>,
    spec: &IpcompSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nexthdr = spec.nexthdr.unwrap_or(17);
    let flags = spec.flags.unwrap_or(0);
    let mut cpi = spec.cpi.unwrap_or(2);
    if spec.oui == Some(true) {
        cpi = 1;
    }
    if spec.deflate == Some(true) {
        cpi = 2;
    }
    if spec.lzs == Some(true) {
        cpi = 3;
    }
    if spec.lzjh == Some(true) {
        cpi = 4;
    }
    let raw_mode = spec.raw == Some(true);
    let data = spec.compdata.as_deref().unwrap_or(&[0, 1, 2, 3, 4, 5]);
    let datalen = if raw_mode && spec.compdata.is_none() {
        0
    } else {
        usize::from(spec.datalen.unwrap_or(data.len() as u16))
    };
    let mut body = Vec::with_capacity(4 + datalen + payload_bytes.len());
    body.push(nexthdr);
    body.push(flags);
    body.extend_from_slice(&cpi.to_be_bytes());
    if spec.compdata.is_some() {
        body.extend_from_slice(data);
    } else if !raw_mode {
        for i in 0..datalen {
            body.push(data.get(i % data.len().max(1)).copied().unwrap_or(i as u8));
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

//! Binary Floor Control Protocol (`bfcp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 8855 Binary Floor Control Protocol (UDP/TCP 5070).

use alloc::vec::Vec;

use crate::ast::BfcpSpec;
use crate::builders::WireContext;

/// Builds a `bfcp` wire payload from `spec` and `payload_bytes`.
pub fn build_bfcp_payload(
    _ctx: &WireContext<'_>,
    spec: &BfcpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.ver.unwrap_or(1) & 0x07;
    let rbit = u8::from(spec.rbit.unwrap_or(false));
    let fbit = u8::from(spec.fbit.unwrap_or(false));
    let primitive = spec.primitive.unwrap_or(1);
    let attrs = spec.attrs.as_deref().unwrap_or(&[]);
    let pdulen = spec
        .pdulen
        .unwrap_or_else(|| u16::try_from(attrs.len() / 4).unwrap_or(0));
    let confid = spec.confid.unwrap_or(1);
    let txnid = spec.txnid.unwrap_or(1);
    let userid = spec.userid.unwrap_or(1);

    let mut out = Vec::with_capacity(12 + attrs.len() + payload_bytes.len());
    out.push((ver << 5) | (rbit << 4) | (fbit << 3));
    out.push(primitive);
    out.extend_from_slice(&pdulen.to_be_bytes());
    out.extend_from_slice(&confid.to_be_bytes());
    out.extend_from_slice(&txnid.to_be_bytes());
    out.extend_from_slice(&userid.to_be_bytes());
    out.extend_from_slice(attrs);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

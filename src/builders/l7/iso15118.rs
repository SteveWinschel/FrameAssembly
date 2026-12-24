//! ISO 15118 V2GTP & SDP (`iso15118`) Layer 7 wire payload builder.
//!
//! Standard: ISO 15118-2:2014 §7.8 (<https://www.iso.org/standard/55366.html>).

use alloc::vec::Vec;
use core::net::Ipv6Addr;

use crate::ast::Iso15118Spec;
use crate::builders::WireContext;

/// Builds an `iso15118` wire payload from `spec` and `payload_bytes`.
pub fn build_iso15118_payload(
    _ctx: &WireContext<'_>,
    spec: &Iso15118Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let v2gver = spec.v2gver.unwrap_or(1);
    let invver = spec.invver.unwrap_or(!v2gver);
    let paytype = spec.paytype.unwrap_or(0x9000);
    let secproto = spec.secproto.unwrap_or(0x10);
    let transproto = spec.transproto.unwrap_or(0x00);

    let mut inner = Vec::new();
    match paytype {
        0x9000 => {
            inner.push(secproto);
            inner.push(transproto);
        }
        0x9001 => {
            let seccip = spec.seccip.unwrap_or(Ipv6Addr::UNSPECIFIED);
            let seccport = spec.seccport.unwrap_or(15118);
            inner.extend_from_slice(&seccip.octets());
            inner.extend_from_slice(&seccport.to_be_bytes());
            inner.push(secproto);
            inner.push(transproto);
        }
        _ => {
            if let Some(exi) = spec.exidata.as_deref() {
                inner.extend_from_slice(exi);
            }
        }
    }

    let paylen = spec
        .paylen
        .unwrap_or_else(|| u32::try_from(inner.len()).unwrap_or(u32::MAX));

    let mut out = Vec::with_capacity(8 + inner.len() + payload_bytes.len());
    out.push(v2gver);
    out.push(invver);
    out.extend_from_slice(&paytype.to_be_bytes());
    out.extend_from_slice(&paylen.to_be_bytes());
    out.extend_from_slice(&inner);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

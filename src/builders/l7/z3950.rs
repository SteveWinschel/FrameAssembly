//! ANSI/NISO Z39.50 Information Retrieval Protocol (`z3950`) wire payload builder.
//!
//! Standard: ANSI/NISO Z39.50-2003 / ISO 23950 (ASN.1 BER, TCP 210).

use alloc::vec::Vec;

use crate::ast::Z3950Spec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;

/// Default zero-modifier `z3950` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x60, 0x11, 0x83, 0x02, 0x05, 0xc0, 0x84, 0x03, 0x01, 0x00, 0x00, 0x85, 0x02, 0x10, 0x00, 0x86,
    0x02, 0x10, 0x00,
];

/// Encodes an unsigned `u32` minimally as big-endian BER integer content bytes.
fn encode_u32_be(val: u32) -> Vec<u8> {
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    be[start..].to_vec()
}

/// Builds a `z3950` BER wire payload from `spec` and `payload_bytes`.
pub fn build_z3950_payload(
    _ctx: &WireContext<'_>,
    spec: &Z3950Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Z3950Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let apdu = spec.apdu.unwrap_or(0).min(29);
    let mut inner = Vec::new();
    if let Some(refid) = spec.refid
        && !refid.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x82, refid.as_bytes()));
    }
    let proto_ver = spec.protoversion.as_deref().unwrap_or(&[0x05, 0xc0]);
    inner.extend_from_slice(&wrap_der_tlv(0x83, proto_ver));
    let opts = spec.options.as_deref().unwrap_or(&[0x01, 0x00, 0x00]);
    inner.extend_from_slice(&wrap_der_tlv(0x84, opts));
    inner.extend_from_slice(&wrap_der_tlv(
        0x85,
        &encode_u32_be(spec.prefmsgsize.unwrap_or(4096)),
    ));
    inner.extend_from_slice(&wrap_der_tlv(
        0x86,
        &encode_u32_be(spec.excrecsize.unwrap_or(4096)),
    ));
    if let Some(v) = spec.idauth
        && !v.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x87, v.as_bytes()));
    }
    if let Some(v) = spec.implid
        && !v.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x88, v.as_bytes()));
    }
    if let Some(v) = spec.implname
        && !v.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x89, v.as_bytes()));
    }
    if let Some(v) = spec.implver
        && !v.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x8a, v.as_bytes()));
    }
    if let Some(v) = spec.database
        && !v.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x8b, v.as_bytes()));
    }
    if let Some(v) = spec.querystr
        && !v.is_empty()
    {
        inner.extend_from_slice(&wrap_der_tlv(0x8c, v.as_bytes()));
    }
    if let Some(cr) = spec.closereason
        && cr != 0
    {
        inner.extend_from_slice(&wrap_der_tlv(0x8d, &[cr]));
    }

    let mut out = wrap_der_tlv(0x60 | apdu, &inner);
    out.extend_from_slice(payload_bytes);
    out
}

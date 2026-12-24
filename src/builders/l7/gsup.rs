//! Osmocom GSUP (`gsup`) Layer 7 wire payload builder.
//!
//! Standard: Osmocom GSUP Specification (TCP 4222 over IPA osmo-proto 0x05).

use alloc::vec::Vec;

use crate::ast::GsupSpec;
use crate::builders::WireContext;

/// Appends an Osmocom GSUP Tag-Length-Value IE onto `out`.
fn push_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    out.push(tag);
    out.push(u8::try_from(val.len()).unwrap_or(255));
    out.extend_from_slice(&val[..val.len().min(255)]);
}

/// Encodes an ASCII decimal IMSI string into GSM 04.08 TBCD octets.
fn encode_tbcd(digits: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(digits.len().div_ceil(2));
    let mut iter = digits.bytes().filter(u8::is_ascii_digit);
    while let Some(lo) = iter.next() {
        let hi = iter.next().map_or(0x0F, |b| b - b'0');
        out.push(((hi & 0x0F) << 4) | ((lo - b'0') & 0x0F));
    }
    out
}

/// Builds a `gsup` wire payload from `spec` and `payload_bytes`.
pub fn build_gsup_payload(
    _ctx: &WireContext<'_>,
    spec: &GsupSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut gsup = Vec::with_capacity(32);
    gsup.push(spec.msgtype.unwrap_or(0x08));
    if let Some(imsi) = spec.imsi
        && !imsi.is_empty()
    {
        push_tlv(&mut gsup, 0x01, &encode_tbcd(imsi));
    }
    if let Some(cause) = spec.cause {
        push_tlv(&mut gsup, 0x02, &[cause]);
    }
    if let Some(mc) = spec.msgclass {
        push_tlv(&mut gsup, 0x0A, &[mc]);
    }
    if let Some(cn) = spec.cndomain {
        push_tlv(&mut gsup, 0x28, &[cn]);
    }
    if let Some(sid) = spec.sessionid {
        push_tlv(&mut gsup, 0x30, &sid.to_be_bytes());
    }
    if let Some(ss) = spec.sessionstate {
        push_tlv(&mut gsup, 0x31, &[ss]);
    }
    if let Some(rat) = spec.rat {
        push_tlv(&mut gsup, 0x32, &[rat]);
    }
    if let Some(src) = spec.sourcename
        && !src.is_empty()
    {
        push_tlv(&mut gsup, 0x60, src.as_bytes());
    }
    if let Some(dst) = spec.destname
        && !dst.is_empty()
    {
        push_tlv(&mut gsup, 0x61, dst.as_bytes());
    }

    let ipa_len = u16::try_from(1usize.saturating_add(gsup.len())).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(4 + gsup.len() + payload_bytes.len());
    out.extend_from_slice(&ipa_len.to_be_bytes());
    out.push(0xEE); // IPA_PROTO_OSMO
    out.push(0x05); // IPA_PROTO_EXT_GSUP
    out.extend_from_slice(&gsup);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

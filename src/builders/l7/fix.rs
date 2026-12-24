//! Financial Information eXchange (FIX) (`fix`) wire payload builder.
//!
//! Standard: FIX Protocol 4.0-5.0SP2 (FIX Trading Community).

use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::FixSpec;
use crate::builders::WireContext;

/// Default zero-modifier `fix` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x38, 0x3d, 0x46, 0x49, 0x58, 0x2e, 0x34, 0x2e, 0x32, 0x01, 0x39, 0x3d, 0x36, 0x37, 0x01, 0x33,
    0x35, 0x3d, 0x41, 0x01, 0x33, 0x34, 0x3d, 0x31, 0x01, 0x34, 0x39, 0x3d, 0x43, 0x4c, 0x49, 0x45,
    0x4e, 0x54, 0x01, 0x35, 0x32, 0x3d, 0x32, 0x30, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x2d, 0x30,
    0x30, 0x3a, 0x30, 0x30, 0x3a, 0x30, 0x30, 0x2e, 0x30, 0x30, 0x30, 0x01, 0x35, 0x36, 0x3d, 0x42,
    0x52, 0x4f, 0x4b, 0x45, 0x52, 0x01, 0x39, 0x38, 0x3d, 0x30, 0x01, 0x31, 0x30, 0x38, 0x3d, 0x33,
    0x30, 0x01, 0x31, 0x30, 0x3d, 0x30, 0x39, 0x37, 0x01,
];

/// Appends one `tag=value\x01` field onto `out`.
fn push_tag_str(out: &mut alloc::string::String, tag: &str, value: &str) {
    out.push_str(tag);
    out.push('=');
    out.push_str(value);
    out.push('\x01');
}

/// Appends one unsigned numeric `tag=value\x01` field onto `out`.
fn push_tag_u64(out: &mut alloc::string::String, tag: &str, value: u64) {
    let _ = write!(out, "{tag}={value}\x01");
}

/// Builds a `fix` wire payload from `spec` and `payload_bytes`.
pub fn build_fix_payload(
    _ctx: &WireContext<'_>,
    spec: &FixSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == FixSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let beginstring = spec.beginstring.unwrap_or("FIX.4.2");
    let msgtype = spec.msgtype.unwrap_or("A");
    let msgseqnum = spec.msgseqnum.unwrap_or(1);
    let sendercomp = spec.sendercomp.unwrap_or("CLIENT");
    let sendingtime = spec.sendingtime.unwrap_or("20260101-00:00:00.000");
    let targetcomp = spec.targetcomp.unwrap_or("BROKER");
    let encryptmethod = spec.encryptmethod.unwrap_or(0);
    let heartbeat = spec.heartbeat.unwrap_or(30);
    let symbol = spec.symbol.unwrap_or("");
    let side = spec.side.unwrap_or(1);
    let orderqty = spec.orderqty.unwrap_or(0);
    let price = spec.price.unwrap_or("");
    let clordid = spec.clordid.unwrap_or("");
    let badfixcsum = spec.badfixcsum.unwrap_or(false);

    let mut inner = alloc::string::String::with_capacity(96);
    push_tag_str(&mut inner, "35", msgtype);
    push_tag_u64(&mut inner, "34", msgseqnum);
    push_tag_str(&mut inner, "49", sendercomp);
    push_tag_str(&mut inner, "52", sendingtime);
    push_tag_str(&mut inner, "56", targetcomp);
    push_tag_u64(&mut inner, "98", u64::from(encryptmethod));
    push_tag_u64(&mut inner, "108", u64::from(heartbeat));
    if !symbol.is_empty() {
        push_tag_str(&mut inner, "55", symbol);
    }
    if side != 1 {
        push_tag_u64(&mut inner, "54", u64::from(side));
    }
    if orderqty != 0 {
        push_tag_u64(&mut inner, "38", orderqty);
    }
    if !price.is_empty() {
        push_tag_str(&mut inner, "44", price);
    }
    if !clordid.is_empty() {
        push_tag_str(&mut inner, "11", clordid);
    }

    let mut msg = alloc::string::String::with_capacity(inner.len() + 40 + payload_bytes.len());
    push_tag_str(&mut msg, "8", beginstring);
    push_tag_u64(&mut msg, "9", inner.len() as u64);
    msg.push_str(&inner);

    let mut csum: u8 = 0;
    for &b in msg.as_bytes() {
        csum = csum.wrapping_add(b);
    }
    if badfixcsum {
        csum = csum.wrapping_add(1);
    }
    let _ = write!(msg, "10={csum:03}\x01");

    let mut out = Vec::with_capacity(msg.len() + payload_bytes.len());
    out.extend_from_slice(msg.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

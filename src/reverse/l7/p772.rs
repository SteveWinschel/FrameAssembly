//! STANAG 4406 Military Messaging (P772) (`p772`) reverse decompiler.
//!
//! Standard: NATO STANAG 4406.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::p772::DEF_APDU;
use crate::reverse::carriers::{c_be_u16, parse_tpkt_cotp_dt, push_bytes_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Standard ISO 8327-1 Session CN parameter bytes matching `DEFAULT_BODY`.
const SES_PARAMS: &[u8] = &[
    0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02,
];

/// ISO 8823 calling and called presentation selectors matching `DEFAULT_BODY`.
const PRES_SELS: &[u8] = &[
    0x81, 0x04, 0x00, 0x00, 0x00, 0x01, 0x82, 0x04, 0x00, 0x00, 0x00, 0x01,
];

/// ACSE BER OID `2.2.1.0.1`.
const ACSE_OID: &[u8] = &[0x52, 0x01, 0x00, 0x01];

/// Default presentation abstract syntax OID string matching `DEFAULT_BODY`.
const DEF_ABSSYN_STR: &str = "1.3.26.0.4406.0.4.1";

/// Default ACSE application context OID string matching `DEFAULT_BODY`.
const DEF_APPCTX_STR: &str = "1.3.26.0.4406.0.4.1";

/// Decodes ASN.1 BER OID content octets into a dotted string.
fn decode_oid(bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut arcs = Vec::new();
    while pos < bytes.len() {
        let mut val = 0u64;
        let mut done = false;
        for _ in 0..10 {
            let b = *bytes.get(pos)?;
            pos += 1;
            val = val.checked_shl(7)?.checked_add(u64::from(b & 0x7F))?;
            if (b & 0x80) == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return None;
        }
        arcs.push(val);
    }
    let &first = arcs.first()?;
    let mut out = String::new();
    if first < 40 {
        let _ = write!(out, "0.{first}");
    } else if first < 80 {
        let _ = write!(out, "1.{}", first - 40);
    } else {
        let _ = write!(out, "2.{}", first - 80);
    }
    for &arc in arcs.get(1..)? {
        let _ = write!(out, ".{arc}");
    }
    Some(out)
}

/// Reads an ISO 8327-1 Session LI length field at `off`, returning `(len, next_off)`.
fn read_ses_len(data: &[u8], off: usize) -> Option<(usize, usize)> {
    let b0 = *data.get(off)?;
    if b0 < 0xFF {
        Some((usize::from(b0), off.checked_add(1)?))
    } else {
        let l = usize::from(c_be_u16(data, off.checked_add(1)?)?);
        Some((l, off.checked_add(3)?))
    }
}

/// Attempts to dissect a `p772` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_p772(payload: &[u8]) -> Option<ProtocolDissection> {
    let inner = parse_tpkt_cotp_dt(payload)?;
    let total = usize::from(c_be_u16(payload, 2)?);
    let spdu = *inner.first()?;
    let (slen, off) = read_ses_len(inner, 1)?;
    let end = off.checked_add(slen)?;
    if end != inner.len() || inner.get(off..off.checked_add(SES_PARAMS.len())?) != Some(SES_PARAMS)
    {
        return None;
    }
    let ud_off = off + SES_PARAMS.len();
    if *inner.get(ud_off)? != 0xC1 {
        return None;
    }
    let (plen, poff) = read_ses_len(inner, ud_off + 1)?;
    if poff.checked_add(plen)? != end {
        return None;
    }
    let pres = inner.get(poff..end)?;
    let (t31, v31, n31) = read_der_tlv(pres, 0)?;
    if t31 != 0x31 || n31 != pres.len() {
        return None;
    }
    let (ta0, va0, oa0) = read_der_tlv(v31, 0)?;
    let (ta2, va2, oa2) = read_der_tlv(v31, oa0)?;
    if ta0 != 0xA0 || va0 != [0x80, 0x01, 0x01] || ta2 != 0xA2 || oa2 != v31.len() {
        return None;
    }
    if va2.get(..PRES_SELS.len()) != Some(PRES_SELS) {
        return None;
    }
    let (ta4, va4, oa4) = read_der_tlv(va2, PRES_SELS.len())?;
    let (t61, v61, n61) = read_der_tlv(va2, oa4)?;
    if ta4 != 0xA4 || t61 != 0x61 || n61 != va2.len() {
        return None;
    }
    // Expect context 1 (ACSE) and context 3 (abstract syntax).
    let (tc1, vc1, oc1) = read_der_tlv(va4, 0)?;
    let (tc3, vc3, nc3) = read_der_tlv(va4, oc1)?;
    if tc1 != 0x30 || tc3 != 0x30 || nc3 != va4.len() {
        return None;
    }
    let (ti1, vi1, oi1) = read_der_tlv(vc1, 0)?;
    let (to1, vo1, _oo1) = read_der_tlv(vc1, oi1)?;
    if ti1 != 0x02 || vi1 != [0x01] || to1 != 0x06 || vo1 != ACSE_OID {
        return None;
    }
    let (ti3, vi3, oi3) = read_der_tlv(vc3, 0)?;
    let (to3, vo3, _oo3) = read_der_tlv(vc3, oi3)?;
    if ti3 != 0x02 || vi3 != [0x03] || to3 != 0x06 {
        return None;
    }
    let abssyn_str = decode_oid(vo3)?;
    let (ts, vs, ns) = read_der_tlv(v61, 0)?;
    if ts != 0x30 || ns != v61.len() {
        return None;
    }
    let (tui, vui, oui) = read_der_tlv(vs, 0)?;
    let (ta0u, va0u, na0u) = read_der_tlv(vs, oui)?;
    if tui != 0x02 || vui != [0x01] || ta0u != 0xA0 || na0u != vs.len() {
        return None;
    }
    let (t60, v60, n60) = read_der_tlv(va0u, 0)?;
    if t60 != 0x60 || n60 != va0u.len() {
        return None;
    }
    let (ta1, va1, oa1) = read_der_tlv(v60, 0)?;
    let (tbe, vbe, nbe) = read_der_tlv(v60, oa1)?;
    if ta1 != 0xA1 || tbe != 0xBE || nbe != v60.len() {
        return None;
    }
    let (to2, vo2, no2) = read_der_tlv(va1, 0)?;
    if to2 != 0x06 || no2 != va1.len() {
        return None;
    }
    let appctx_str = decode_oid(vo2)?;
    if abssyn_str != DEF_ABSSYN_STR && appctx_str != DEF_APPCTX_STR {
        return None;
    }
    let (t28, v28, n28) = read_der_tlv(vbe, 0)?;
    if t28 != 0x28 || n28 != vbe.len() {
        return None;
    }
    let (te_o, ve_o, oe_o) = read_der_tlv(v28, 0)?;
    let (te_i, ve_i, oe_i) = read_der_tlv(v28, oe_o)?;
    let (te_a, apdu, ne_a) = read_der_tlv(v28, oe_i)?;
    if te_o != 0x06
        || ve_o != [0x51, 0x01]
        || te_i != 0x02
        || ve_i != [0x03]
        || te_a != 0xA0
        || ne_a != v28.len()
    {
        return None;
    }
    let mut tokens = String::from("p772");
    push_if(&mut tokens, "spdu", spdu, 13);
    push_str_if(&mut tokens, "appctx", &appctx_str, DEF_APPCTX_STR);
    push_str_if(&mut tokens, "abssyn", &abssyn_str, DEF_ABSSYN_STR);
    push_bytes_if(&mut tokens, "apduhex", apdu, DEF_APDU);
    Some(ProtocolDissection {
        protocol: Protocol::P772,
        tokens,
        residual_payload: payload.get(total..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

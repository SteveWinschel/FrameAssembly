//! ITU-T X.228 RTSE Reliable Transfer (`rtse`) reverse decompiler.
//!
//! Standard: ITU-T X.228.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::rtse::DEF_APDU;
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

/// Default presentation abstract syntax OID string matching `DEFAULT_BODY`.
const DEF_ABSSYN_STR: &str = "2.6.0.2.12";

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

/// Attempts to dissect a `rtse` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtse(payload: &[u8]) -> Option<ProtocolDissection> {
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
    // Non-ACSE `rtse` carries exactly one presentation context (ctx 3).
    let (tc, vc, nc) = read_der_tlv(va4, 0)?;
    if tc != 0x30 || nc != va4.len() {
        return None;
    }
    let (ti, vi, oi) = read_der_tlv(vc, 0)?;
    let (to, vo, _oo) = read_der_tlv(vc, oi)?;
    if ti != 0x02 || vi != [0x03] || to != 0x06 {
        return None;
    }
    let abssyn_str = decode_oid(vo)?;
    let (ts, vs, ns) = read_der_tlv(v61, 0)?;
    if ts != 0x30 || ns != v61.len() {
        return None;
    }
    let (tui, vui, oui) = read_der_tlv(vs, 0)?;
    let (ta0u, apdu, na0u) = read_der_tlv(vs, oui)?;
    if tui != 0x02 || vui != [0x03] || ta0u != 0xA0 || na0u != vs.len() {
        return None;
    }
    if abssyn_str != DEF_ABSSYN_STR && (abssyn_str == "2.5.9.1" || apdu.first() != Some(&0xA0)) {
        return None;
    }
    let mut tokens = String::from("rtse");
    push_if(&mut tokens, "spdu", spdu, 13);
    push_str_if(&mut tokens, "abssyn", &abssyn_str, DEF_ABSSYN_STR);
    push_bytes_if(&mut tokens, "apduhex", apdu, DEF_APDU);
    Some(ProtocolDissection {
        protocol: Protocol::Rtse,
        tokens,
        residual_payload: payload.get(total..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

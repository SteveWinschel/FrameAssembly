//! ISO 8823 / X.226 OSI Presentation (`osipres`) reverse decompiler.
//!
//! Standard: ISO/IEC 8823 / ITU-T X.226.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_tpkt_cotp_dt, push_bytes_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if};

/// Standard ISO 8327-1 Session CN parameter bytes matching `DEFAULT_BODY`.
const SES_PARAMS: &[u8] = &[
    0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02,
];

/// ISO 8823 calling and called presentation selectors matching `DEFAULT_BODY`.
const PRES_SELS: &[u8] = &[
    0x81, 0x04, 0x00, 0x00, 0x00, 0x01, 0x82, 0x04, 0x00, 0x00, 0x00, 0x01,
];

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

/// Attempts to dissect a `osipres` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osipres(payload: &[u8]) -> Option<ProtocolDissection> {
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
    let apdu = va2.get(PRES_SELS.len()..)?;
    if apdu.first() == Some(&0xA4) || apdu.first() == Some(&0x61) {
        return None;
    }
    let mut tokens = String::from("osipres");
    push_if(&mut tokens, "spdu", spdu, 13);
    push_bytes_if(&mut tokens, "apduhex", apdu, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Osipres,
        tokens,
        residual_payload: payload.get(total..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

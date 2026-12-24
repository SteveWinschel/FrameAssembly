//! ITU-T X.411 X.400 P1 MTS Transfer (`x400p1`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T X.411 / X.419.

use alloc::vec::Vec;

use crate::ast::X400p1Spec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_tpkt_cotp_dt, wrap_der_tlv};

/// Standard ISO 8327-1 Session CN parameter bytes matching the default wire body.
const SES_PARAMS: &[u8] = &[
    0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02,
];

/// ISO 8823 Presentation mode-selector matching the default wire body.
const PRES_MODE: &[u8] = &[0xA0, 0x03, 0x80, 0x01, 0x01];

/// ISO 8823 calling and called presentation selectors matching the default wire body.
const PRES_SELS: &[u8] = &[
    0x81, 0x04, 0x00, 0x00, 0x00, 0x01, 0x82, 0x04, 0x00, 0x00, 0x00, 0x01,
];

/// ACSE BER OID `2.2.1.0.1`.
const ACSE_OID: &[u8] = &[0x52, 0x01, 0x00, 0x01];

/// Default presentation abstract syntax OID (`2.6.0.2.12`).
const DEF_ABSSYN_OID: &[u8] = &[0x56, 0x00, 0x02, 0x0C];

/// Default ACSE application context OID (`2.6.0.1.6`).
const DEF_APPCTX_OID: &[u8] = &[0x56, 0x00, 0x01, 0x06];

/// Default BER-encoded `x400p1` application PDU matching the default wire body.
pub(crate) const DEF_APDU: &[u8] = &[
    0xB0, 0x0F, 0x80, 0x01, 0x00, 0x81, 0x01, 0x03, 0x82, 0x01, 0x00, 0xA3, 0x04, 0xA0, 0x02, 0x31,
    0x00,
];

/// Pushes a single base-128 VLQ OID subidentifier into `out`.
fn push_base128(out: &mut Vec<u8>, mut val: u64) {
    let mut buf = [0u8; 10];
    let mut idx = 0usize;
    buf[idx] = (val & 0x7F) as u8;
    val >>= 7;
    while val > 0 && idx + 1 < buf.len() {
        idx += 1;
        buf[idx] = 0x80 | ((val & 0x7F) as u8);
        val >>= 7;
    }
    for i in (0..=idx).rev() {
        out.push(buf[i]);
    }
}

/// Encodes a dotted OID string into ASN.1 BER content octets.
fn encode_oid(oid: &str) -> Option<Vec<u8>> {
    let mut parts = oid.split('.');
    let first: u64 = parts.next()?.parse().ok()?;
    let second: u64 = parts.next()?.parse().ok()?;
    if first > 2 || (first < 2 && second > 39) {
        return None;
    }
    let mut out = Vec::new();
    push_base128(&mut out, first.checked_mul(40)?.checked_add(second)?);
    for seg in parts {
        let arc: u64 = seg.parse().ok()?;
        push_base128(&mut out, arc);
    }
    Some(out)
}

/// Appends an ISO 8327-1 Session LI length field (extended `0xFF u16` for `>= 255`).
fn push_ses_len(out: &mut Vec<u8>, len: usize) {
    if len < 0xFF {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0xFF);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    }
}

/// Builds a `x400p1` wire payload from `spec` and `payload_bytes`.
///
/// Note: COTP CR modifiers do not exist on a COTP DT-framed `x400p1` PDU.
pub fn build_x400p1_payload(
    _ctx: &WireContext<'_>,
    spec: &X400p1Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let spdu = spec.spdu.unwrap_or(13);
    let appctx_oid = spec
        .appctx
        .filter(|s| !s.is_empty())
        .and_then(encode_oid)
        .unwrap_or_else(|| DEF_APPCTX_OID.to_vec());
    let abssyn_oid = spec
        .abssyn
        .filter(|s| !s.is_empty())
        .and_then(encode_oid)
        .unwrap_or_else(|| DEF_ABSSYN_OID.to_vec());
    let apdu = spec
        .apduhex
        .as_deref()
        .filter(|b| !b.is_empty())
        .unwrap_or(DEF_APDU);

    let mut ctx1 = Vec::with_capacity(16);
    ctx1.extend_from_slice(&[0x02, 0x01, 0x01]);
    ctx1.extend_from_slice(&wrap_der_tlv(0x06, ACSE_OID));
    ctx1.extend_from_slice(&[0x30, 0x04, 0x06, 0x02, 0x51, 0x01]);

    let mut ctx3 = Vec::with_capacity(16 + abssyn_oid.len());
    ctx3.extend_from_slice(&[0x02, 0x01, 0x03]);
    ctx3.extend_from_slice(&wrap_der_tlv(0x06, &abssyn_oid));
    ctx3.extend_from_slice(&[0x30, 0x04, 0x06, 0x02, 0x51, 0x01]);

    let c1_tlv = wrap_der_tlv(0x30, &ctx1);
    let c3_tlv = wrap_der_tlv(0x30, &ctx3);
    let mut a4_inner = Vec::with_capacity(c1_tlv.len() + c3_tlv.len());
    a4_inner.extend_from_slice(&c1_tlv);
    a4_inner.extend_from_slice(&c3_tlv);
    let a4 = wrap_der_tlv(0xA4, &a4_inner);

    let a1 = wrap_der_tlv(0xA1, &wrap_der_tlv(0x06, &appctx_oid));
    let ext_a0 = wrap_der_tlv(0xA0, apdu);
    let mut ext_inner = Vec::with_capacity(7 + ext_a0.len());
    ext_inner.extend_from_slice(&[0x06, 0x02, 0x51, 0x01, 0x02, 0x01, 0x03]);
    ext_inner.extend_from_slice(&ext_a0);
    let be = wrap_der_tlv(0xBE, &wrap_der_tlv(0x28, &ext_inner));
    let mut aarq_inner = Vec::with_capacity(a1.len() + be.len());
    aarq_inner.extend_from_slice(&a1);
    aarq_inner.extend_from_slice(&be);
    let a0_ud = wrap_der_tlv(0xA0, &wrap_der_tlv(0x60, &aarq_inner));
    let mut pdv = Vec::with_capacity(3 + a0_ud.len());
    pdv.extend_from_slice(&[0x02, 0x01, 0x01]);
    pdv.extend_from_slice(&a0_ud);
    let u61 = wrap_der_tlv(0x61, &wrap_der_tlv(0x30, &pdv));

    let mut a2_inner = Vec::with_capacity(PRES_SELS.len() + a4.len() + u61.len());
    a2_inner.extend_from_slice(PRES_SELS);
    a2_inner.extend_from_slice(&a4);
    a2_inner.extend_from_slice(&u61);
    let a2 = wrap_der_tlv(0xA2, &a2_inner);
    let mut cp_inner = Vec::with_capacity(PRES_MODE.len() + a2.len());
    cp_inner.extend_from_slice(PRES_MODE);
    cp_inner.extend_from_slice(&a2);
    let pres = wrap_der_tlv(0x31, &cp_inner);

    let mut ses_params = Vec::with_capacity(SES_PARAMS.len() + 4 + pres.len());
    ses_params.extend_from_slice(SES_PARAMS);
    ses_params.push(0xC1);
    push_ses_len(&mut ses_params, pres.len());
    ses_params.extend_from_slice(&pres);
    let mut ses = Vec::with_capacity(4 + ses_params.len());
    ses.push(spdu);
    push_ses_len(&mut ses, ses_params.len());
    ses.extend_from_slice(&ses_params);
    let mut body = build_tpkt_cotp_dt(&ses);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

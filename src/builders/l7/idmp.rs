//! X.519 Internet Directly Mapped Protocol (IDMP) (`idmp`) wire payload builder.
//!
//! Standard: ITU-T X.519 IDMP (TCP 1102).

use alloc::vec::Vec;

use crate::ast::IdmpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;

/// Default zero-modifier `idmp` payload verified against `sharkd 4.6.10` (`[9] EXPLICIT NULL` unbind).
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x01, 0x01, 0x00, 0x00, 0x00, 0x04, 0xa9, 0x02, 0x05, 0x00];

/// Builds an `idmp` wire payload from `spec` and `payload_bytes`.
pub fn build_idmp_payload(
    _ctx: &WireContext<'_>,
    spec: &IdmpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == IdmpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let ver = spec.idmpver.unwrap_or(1);
    let final_flag = spec.r#final.unwrap_or(1);

    let has_pdu = spec.pdutype.is_some()
        || spec.invokeid.is_some()
        || spec.opcode.is_some()
        || spec.protooid.is_some()
        || spec.callingae.is_some()
        || spec.calledae.is_some()
        || spec.argder.is_some();

    let mut pdu = Vec::new();
    if has_pdu {
        let mut seq = Vec::new();
        if let Some(inv) = spec.invokeid
            && inv != 0
        {
            seq.extend_from_slice(&wrap_der_tlv(0x80, &inv.to_be_bytes()));
        }
        if let Some(op) = spec.opcode
            && op != 0
        {
            seq.extend_from_slice(&wrap_der_tlv(0x81, &op.to_be_bytes()));
        }
        if let Some(oid) = spec.protooid
            && !oid.is_empty()
        {
            seq.extend_from_slice(&wrap_der_tlv(0x82, oid.as_bytes()));
        }
        if let Some(cae) = spec.callingae
            && !cae.is_empty()
        {
            seq.extend_from_slice(&wrap_der_tlv(0x83, cae.as_bytes()));
        }
        if let Some(dae) = spec.calledae
            && !dae.is_empty()
        {
            seq.extend_from_slice(&wrap_der_tlv(0x84, dae.as_bytes()));
        }
        if let Some(ref arg) = spec.argder
            && !arg.is_empty()
        {
            seq.extend_from_slice(&wrap_der_tlv(0x85, arg));
        }
        let tag_num = spec.pdutype.unwrap_or(0).min(10);
        if seq.is_empty() && tag_num == 9 {
            seq.extend_from_slice(&[0x05, 0x00]);
        }
        pdu = wrap_der_tlv(0xa0 | tag_num, &seq);
    }

    let idmplen = spec.idmplen.unwrap_or(pdu.len() as u32);
    let mut out = Vec::with_capacity(6 + pdu.len() + payload_bytes.len());
    out.push(ver);
    out.push(final_flag);
    out.extend_from_slice(&idmplen.to_be_bytes());
    out.extend_from_slice(&pdu);
    out.extend_from_slice(payload_bytes);
    out
}

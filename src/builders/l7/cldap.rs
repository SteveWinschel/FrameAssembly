//! Connectionless LDAP (CLDAP) (`cldap`) wire builder.
//!
//! Standard: RFC 1798 / RFC 3893 / MS-ADTS 6.3.3.

use crate::ast::CldapSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;
use alloc::vec::Vec;

/// Encodes a non-negative `u32` as minimal big-endian ASN.1 BER INTEGER content bytes.
fn encode_ber_u32(val: u32) -> Vec<u8> {
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(3);
    let mut out = Vec::with_capacity(5);
    if (be[start] & 0x80) != 0 {
        out.push(0);
    }
    out.extend_from_slice(&be[start..]);
    out
}

/// Builds a `cldap` wire payload from `spec` and `payload_bytes`.
pub fn build_cldap_payload(
    _ctx: &WireContext<'_>,
    spec: &CldapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgid = spec.msgid.unwrap_or(1);
    let basedn = spec.basedn.unwrap_or("");
    let scope = spec.scope.unwrap_or(0);
    let deref = spec.deref.unwrap_or(0);
    let sizelimit = spec.sizelimit.unwrap_or(0);
    let timelimit = spec.timelimit.unwrap_or(0);
    let typesonly = spec.typesonly.unwrap_or(false);
    let filter = spec.filter.unwrap_or("objectclass");
    let resultcode = spec.resultcode.unwrap_or(0);
    let op_tag = if spec.searchdone == Some(true) {
        0x65u8
    } else if spec.searchres == Some(true) {
        0x64u8
    } else {
        let _ = spec.searchreq;
        0x63u8
    };
    let mut op_val = Vec::with_capacity(48);
    if op_tag == 0x65 {
        op_val.extend_from_slice(&wrap_der_tlv(0x0A, &[resultcode]));
        op_val.extend_from_slice(&wrap_der_tlv(0x04, basedn.as_bytes()));
        op_val.extend_from_slice(&wrap_der_tlv(0x04, b""));
    } else if op_tag == 0x64 {
        op_val.extend_from_slice(&wrap_der_tlv(0x04, basedn.as_bytes()));
        op_val.extend_from_slice(&wrap_der_tlv(0x30, &[]));
    } else {
        op_val.extend_from_slice(&wrap_der_tlv(0x04, basedn.as_bytes()));
        op_val.extend_from_slice(&wrap_der_tlv(0x0A, &[scope]));
        op_val.extend_from_slice(&wrap_der_tlv(0x0A, &[deref]));
        op_val.extend_from_slice(&wrap_der_tlv(0x02, &encode_ber_u32(sizelimit)));
        op_val.extend_from_slice(&wrap_der_tlv(0x02, &encode_ber_u32(timelimit)));
        op_val.extend_from_slice(&wrap_der_tlv(0x01, &[if typesonly { 0xFF } else { 0x00 }]));
        op_val.extend_from_slice(&wrap_der_tlv(0x87, filter.as_bytes()));
        op_val.extend_from_slice(&wrap_der_tlv(0x30, &[]));
    }
    let mut msg = Vec::with_capacity(op_val.len() + 16);
    msg.extend_from_slice(&wrap_der_tlv(0x02, &encode_ber_u32(msgid)));
    msg.extend_from_slice(&wrap_der_tlv(op_tag, &op_val));
    let mut body = wrap_der_tlv(0x30, &msg);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

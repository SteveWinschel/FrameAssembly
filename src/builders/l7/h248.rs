//! ITU-T H.248.1 Binary (`h248`) wire payload builder.
//!
//! Standard: ITU-T H.248.1 Binary (ASN.1 BER).

use crate::ast::H248Spec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Encodes an unsigned integer as minimal big-endian bytes.
fn min_be_u32(val: u32) -> Vec<u8> {
    let b = val.to_be_bytes();
    let start = b.iter().position(|&x| x != 0).unwrap_or(3);
    b[start..].to_vec()
}

/// Builds a `h248` wire payload from `spec` and `payload_bytes`.
pub fn build_h248_payload(
    _ctx: &WireContext<'_>,
    spec: &H248Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let mid_oct = match spec.midip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => Ipv4Addr::new(10, 0, 0, 1).octets(),
    };
    let midport = spec.midport.unwrap_or(2945);
    let txid = spec.txid.unwrap_or(1);
    let ctxid = spec.ctxid.unwrap_or(0);

    let mut ip4 = wrap_der_tlv(0x80, &mid_oct);
    ip4.extend_from_slice(&wrap_der_tlv(0x81, &midport.to_be_bytes()));
    let mid = wrap_der_tlv(0xA1, &wrap_der_tlv(0xA0, &ip4));

    let tx_tag = if spec.txack {
        0xA4u8
    } else if spec.txpending {
        0xA3u8
    } else if spec.txreply {
        0xA2u8
    } else {
        let _ = spec.txreq;
        0xA1u8
    };

    let mut action = wrap_der_tlv(0x80, &min_be_u32(ctxid));
    if let Some(tid) = spec.termid {
        action.extend_from_slice(&wrap_der_tlv(0x81, tid.as_bytes()));
    }
    if let Some(ec) = spec.errcode {
        let mut err = wrap_der_tlv(0x80, &ec.to_be_bytes());
        if let Some(et) = spec.errtext {
            err.extend_from_slice(&wrap_der_tlv(0x81, et.as_bytes()));
        }
        action.extend_from_slice(&wrap_der_tlv(0xA2, &err));
    }
    let tx_body = if tx_tag == 0xA3 || tx_tag == 0xA4 {
        wrap_der_tlv(0x80, &min_be_u32(txid))
    } else {
        let mut inner = wrap_der_tlv(0x80, &min_be_u32(txid));
        inner.extend_from_slice(&wrap_der_tlv(0xA1, &wrap_der_tlv(0x30, &action)));
        wrap_der_tlv(0xA0, &inner)
    };
    let msg_body = wrap_der_tlv(0xA2, &wrap_der_tlv(tx_tag, &tx_body));

    let mut msg = wrap_der_tlv(0x80, &[version]);
    msg.extend_from_slice(&mid);
    msg.extend_from_slice(&msg_body);
    let mut out = wrap_der_tlv(0x30, &wrap_der_tlv(0xA1, &msg));
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

//! SNMP Multiplex Protocol (SMUX) (`smux`) wire payload builder.
//!
//! Standard: RFC 1227 (SNMP MUX Protocol and MIB, IANA TCP 199).

use alloc::vec::Vec;

use crate::ast::SmuxSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;

/// Default zero-modifier `smux` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x41, 0x01, 0x00];

/// Encodes a signed `i32` as minimal two's-complement ASN.1 BER INTEGER TLV.
fn encode_ber_i32(val: i32) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0usize;
    while start < 3 {
        let cur = bytes[start];
        let next = bytes[start + 1];
        if (cur == 0x00 && (next & 0x80) == 0) || (cur == 0xFF && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    wrap_der_tlv(0x02, &bytes[start..])
}

/// Encodes a dotted-decimal OID string as an ASN.1 BER OBJECT IDENTIFIER TLV.
fn encode_ber_oid(oid: &str) -> Vec<u8> {
    let mut parts = oid.split('.').filter_map(|p| p.parse::<u32>().ok());
    let first = parts.next().unwrap_or(1);
    let second = parts.next().unwrap_or(3);
    let mut raw = Vec::with_capacity(16);
    raw.push((first.saturating_mul(40).saturating_add(second)) as u8);
    for arc in parts {
        let mut stack = [0u8; 5];
        let mut idx = 0usize;
        let mut v = arc;
        stack[idx] = (v & 0x7F) as u8;
        idx += 1;
        v >>= 7;
        while v > 0 && idx < 5 {
            stack[idx] = ((v & 0x7F) as u8) | 0x80;
            idx += 1;
            v >>= 7;
        }
        while idx > 0 {
            idx -= 1;
            raw.push(stack[idx]);
        }
    }
    wrap_der_tlv(0x06, &raw)
}

/// Builds a `smux` wire payload from `spec` and `payload_bytes`.
pub fn build_smux_payload(
    _ctx: &WireContext<'_>,
    spec: &SmuxSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SmuxSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let pdu = spec.pdu.unwrap_or("close");
    let frame = match pdu {
        "open" => {
            let mut inner = Vec::with_capacity(48);
            inner.extend_from_slice(&encode_ber_i32(i32::from(spec.smuxver.unwrap_or(0))));
            inner.extend_from_slice(&encode_ber_oid(spec.identity.unwrap_or("1.3.6.1.4.1")));
            inner.extend_from_slice(&wrap_der_tlv(0x04, spec.descr.unwrap_or("").as_bytes()));
            inner.extend_from_slice(&wrap_der_tlv(0x04, spec.passwd.unwrap_or("").as_bytes()));
            wrap_der_tlv(0x60, &inner)
        }
        "rreq" => {
            let mut inner = Vec::with_capacity(32);
            inner.extend_from_slice(&encode_ber_oid(spec.subtree.unwrap_or("1.3.6.1.2.1")));
            inner.extend_from_slice(&encode_ber_i32(spec.priority.unwrap_or(-1)));
            inner.extend_from_slice(&encode_ber_i32(i32::from(spec.operation.unwrap_or(2))));
            wrap_der_tlv(0x62, &inner)
        }
        "rrsp" => {
            let inner = encode_ber_i32(spec.priority.unwrap_or(-1));
            wrap_der_tlv(0x43, &inner[2..])
        }
        "sout" => wrap_der_tlv(0x44, &[u8::from(spec.commit.unwrap_or(true))]),
        "get" | "getnext" | "response" | "set" | "trap" => {
            let tag = match pdu {
                "get" => 0xA0,
                "getnext" => 0xA1,
                "response" => 0xA2,
                "set" => 0xA3,
                _ => 0xA4,
            };
            let mut inner = Vec::with_capacity(16);
            inner.extend_from_slice(&encode_ber_i32(spec.reqid.unwrap_or(1)));
            inner.extend_from_slice(&encode_ber_i32(0));
            inner.extend_from_slice(&encode_ber_i32(0));
            inner.extend_from_slice(&wrap_der_tlv(0x30, &[]));
            wrap_der_tlv(tag, &inner)
        }
        _ => wrap_der_tlv(0x41, &[spec.reason.unwrap_or(0)]),
    };

    let mut out = Vec::with_capacity(frame.len() + payload_bytes.len());
    out.extend_from_slice(&frame);
    out.extend_from_slice(payload_bytes);
    out
}

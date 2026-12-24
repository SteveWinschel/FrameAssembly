//! Certificate Management Protocol (CMP) (`cmp`) wire payload builder.
//!
//! Standard: RFC 4210 / RFC 6712 (TCP 829).

use alloc::vec::Vec;

use crate::ast::CmpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;

/// Default zero-modifier `cmp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x05, 0x00, 0x30, 0x00, 0x00, 0x00];

/// Encodes an unsigned integer minimally as DER INTEGER value bytes.
fn encode_uint_be(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let mut out = Vec::with_capacity(be.len() - first + 1);
    if (be[first] & 0x80) != 0 {
        out.push(0);
    }
    out.extend_from_slice(&be[first..]);
    out
}

/// Encodes a `GeneralName ::= [4] EXPLICIT Name` holding a single CommonName (`2.5.4.3`).
fn encode_dir_name_cn(cn: &str) -> Vec<u8> {
    let oid = wrap_der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = wrap_der_tlv(0x0c, cn.as_bytes());
    let mut atv = oid;
    atv.extend_from_slice(&val);
    let rdn = wrap_der_tlv(0x31, &wrap_der_tlv(0x30, &atv));
    let name = wrap_der_tlv(0x30, &rdn);
    wrap_der_tlv(0xa4, &name)
}

/// Builds a `cmp` wire payload from `spec` and `payload_bytes`.
pub fn build_cmp_payload(
    _ctx: &WireContext<'_>,
    spec: &CmpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == CmpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tcp_type = spec.tcpmsgtype.unwrap_or(0);
    let der = if let Some(ref raw) = spec.pkider {
        raw.clone()
    } else {
        let pvno = spec.pvno.unwrap_or(2);
        let bodytype = spec.bodytype.unwrap_or(0).min(26);

        let mut hdr_inner = Vec::new();
        hdr_inner.extend_from_slice(&wrap_der_tlv(0x02, &[pvno]));
        hdr_inner.extend_from_slice(&encode_dir_name_cn(spec.senderdn.unwrap_or("")));
        hdr_inner.extend_from_slice(&encode_dir_name_cn(spec.recipientdn.unwrap_or("")));
        if let Some(ref tx) = spec.txid
            && !tx.is_empty()
        {
            hdr_inner.extend_from_slice(&wrap_der_tlv(0xa4, &wrap_der_tlv(0x04, tx)));
        }
        if let Some(ref sn) = spec.sendernonce
            && !sn.is_empty()
        {
            hdr_inner.extend_from_slice(&wrap_der_tlv(0xa5, &wrap_der_tlv(0x04, sn)));
        }
        if let Some(ref rn) = spec.recipnonce
            && !rn.is_empty()
        {
            hdr_inner.extend_from_slice(&wrap_der_tlv(0xa6, &wrap_der_tlv(0x04, rn)));
        }
        if let Some(ft) = spec.freetext
            && !ft.is_empty()
        {
            hdr_inner.extend_from_slice(&wrap_der_tlv(
                0xa7,
                &wrap_der_tlv(0x30, &wrap_der_tlv(0x0c, ft.as_bytes())),
            ));
        }
        let header = wrap_der_tlv(0x30, &hdr_inner);

        let body_inner = if let Some(pollref) = spec.pollref {
            wrap_der_tlv(
                0x30,
                &wrap_der_tlv(
                    0x30,
                    &wrap_der_tlv(0x02, &encode_uint_be(u64::from(pollref))),
                ),
            )
        } else if let Some(status) = spec.pkistatus {
            wrap_der_tlv(0x30, &wrap_der_tlv(0x02, &[status]))
        } else {
            wrap_der_tlv(0x30, &[])
        };
        let pki_body = wrap_der_tlv(0xa0 | bodytype, &body_inner);

        let mut msg_inner = header;
        msg_inner.extend_from_slice(&pki_body);
        wrap_der_tlv(0x30, &msg_inner)
    };

    let frame_len = (1 + der.len()) as u32;
    let mut out = Vec::with_capacity(5 + der.len() + payload_bytes.len());
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.push(tcp_type);
    out.extend_from_slice(&der);
    out.extend_from_slice(payload_bytes);
    out
}

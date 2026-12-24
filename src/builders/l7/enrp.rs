//! Endpoint Handlespace Redundancy Protocol (`enrp`) wire payload builder.
//!
//! Standard: RFC 5353 (RSerPool ENRP).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::EnrpSpec;
use crate::builders::WireContext;

/// Builds an `enrp` wire payload from `spec` and `payload_bytes`.
pub fn build_enrp_payload(
    _ctx: &WireContext<'_>,
    spec: &EnrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(1);
    let replyreq = spec.replyreq.unwrap_or(false);
    let flags = spec.flags.unwrap_or(0) | u8::from(replyreq);
    let senderid = spec.senderid.unwrap_or(1);
    let receiverid = spec.receiverid.unwrap_or(2);
    let paramtype = spec.paramtype.unwrap_or(0);
    let ipv4addr = match spec.ipv4addr {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let transportport = spec.transportport.unwrap_or(0);
    let transportuse = spec.transportuse.unwrap_or(0);
    let causecode = spec.causecode.unwrap_or(0);
    let causeinfo = spec.causeinfo.as_deref().unwrap_or(&[]);

    let mut tlvs = Vec::new();
    if ipv4addr != [0, 0, 0, 0] {
        tlvs.extend_from_slice(&0x0001u16.to_be_bytes());
        tlvs.extend_from_slice(&8u16.to_be_bytes());
        tlvs.extend_from_slice(&ipv4addr);
    }
    if transportport != 0 || transportuse != 0 {
        tlvs.extend_from_slice(&0x0004u16.to_be_bytes());
        tlvs.extend_from_slice(&8u16.to_be_bytes());
        tlvs.extend_from_slice(&transportport.to_be_bytes());
        tlvs.extend_from_slice(&transportuse.to_be_bytes());
    }
    if causecode != 0 || !causeinfo.is_empty() {
        let clen = 4 + causeinfo.len();
        let tlv_len = u16::try_from(4 + clen).unwrap_or(u16::MAX);
        tlvs.extend_from_slice(&0x0008u16.to_be_bytes());
        tlvs.extend_from_slice(&tlv_len.to_be_bytes());
        tlvs.extend_from_slice(&causecode.to_be_bytes());
        let info_len = u16::try_from(causeinfo.len()).unwrap_or(u16::MAX);
        tlvs.extend_from_slice(&info_len.to_be_bytes());
        tlvs.extend_from_slice(&causeinfo[..usize::from(info_len)]);
        let pad = (4 - (causeinfo.len() % 4)) % 4;
        tlvs.resize(tlvs.len() + pad, 0u8);
    }
    if paramtype != 0 && !matches!(paramtype, 0x0001 | 0x0004 | 0x0008) {
        tlvs.extend_from_slice(&paramtype.to_be_bytes());
        tlvs.extend_from_slice(&4u16.to_be_bytes());
    }

    let msg_len = u16::try_from(12 + tlvs.len()).unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(12 + tlvs.len() + payload_bytes.len());
    body.push(msgtype);
    body.push(flags);
    body.extend_from_slice(&msg_len.to_be_bytes());
    body.extend_from_slice(&senderid.to_be_bytes());
    body.extend_from_slice(&receiverid.to_be_bytes());
    body.extend_from_slice(&tlvs);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

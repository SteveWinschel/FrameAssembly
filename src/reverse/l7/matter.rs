//! Matter Smart Home Protocol (Unencrypted Secure Channel / MRP) reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `matter` packets on UDP or TCP port
//! `5540`. It validates the unencrypted Matter Message Header (`session_id = 0`, optional 64-bit
//! `source_node_id`), MRP Protocol Header (`protocol_id = 0x0000`), and Secure Channel TLV
//! structures across `PBKDFParamRequest`, `PBKDFParamResponse`, `PASE_Pake1`, and `mrpack`,
//! forwarding trailing bytes in `residual_payload`.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::checked_le_u32;

/// Canonical TLV payload of `PBKDFParamRequest` (`opcode = 0x20`).
fn matches_pbkdf_req_tlv(b: &[u8]) -> Option<usize> {
    if b.len() < 46 {
        return None;
    }
    if b.get(..4) == Some(&[0x15, 0x30, 0x01, 32])
        && b.get(4..36)?.iter().all(|&x| x == 0x01)
        && b.get(36..46) == Some(&[0x25, 0x02, 0x01, 0x00, 0x24, 0x03, 0x00, 0x28, 0x04, 0x18])
    {
        Some(46)
    } else {
        None
    }
}

/// Canonical TLV payload of `PBKDFParamResponse` (`opcode = 0x21`).
fn matches_pbkdf_resp_tlv(b: &[u8]) -> Option<usize> {
    if b.len() < 76 {
        return None;
    }
    if b.get(..4) == Some(&[0x15, 0x30, 0x01, 32])
        && b.get(4..36)?.iter().all(|&x| x == 0x02)
        && b.get(36..39) == Some(&[0x30, 0x02, 32])
        && b.get(39..71)?.iter().all(|&x| x == 0x03)
        && b.get(71..76) == Some(&[0x25, 0x03, 0x02, 0x00, 0x18])
    {
        Some(76)
    } else {
        None
    }
}

/// Dissects an unencrypted Matter Secure Channel / MRP packet over UDP, TCP, or universal carriers.
pub(crate) fn dissect_matter(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let valid_tp = transport == TransportProto::Udp
        || transport == TransportProto::Tcp
        || transport.is_universal_carrier();
    if !valid_tp || !(src_port == 5540 || dst_port == 5540) || payload.len() < 14 {
        return None;
    }

    let msg_flags = payload[0];
    if !matches!(msg_flags, 0x00 | 0x04)
        || payload[1] != 0x00
        || payload[2] != 0x00
        || payload[3] != 0x00
    {
        return None;
    }
    let msg_counter = checked_le_u32(payload, 4)?;
    let mut pos = 8usize;
    let src_node_id: Option<u64> = if msg_flags == 0x04 {
        let b = payload.get(pos..pos.checked_add(8)?)?;
        pos += 8;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    } else {
        None
    };

    let proto = payload.get(pos..)?;
    if proto.len() < 6 {
        return None;
    }
    let exch_flags = proto[0];
    let opcode = proto[1];
    let exch_id = u16::from_le_bytes([proto[2], proto[3]]);
    let proto_id = u16::from_le_bytes([proto[4], proto[5]]);
    if proto_id != 0x0000 {
        return None;
    }
    let body = proto.get(6..)?;

    let mut tokens = String::from("matter");
    let tlv_consumed: usize = match (exch_flags, opcode) {
        (0x05, 0x20) => matches_pbkdf_req_tlv(body)?,
        (0x04, 0x21) => {
            tokens.push_str(" pbkdfparamresp");
            matches_pbkdf_resp_tlv(body)?
        }
        (0x05, 0x22) => {
            if body.len() < 70
                || body.get(..5) != Some(&[0x15, 0x30, 0x01, 65, 0x04])
                || !body.get(5..69)?.iter().all(|&x| x == 0x02)
                || body.get(69) != Some(&0x18)
            {
                return None;
            }
            tokens.push_str(" pasepake1");
            70
        }
        (0x02, 0x10) => {
            if checked_le_u32(body, 0)? != msg_counter {
                return None;
            }
            tokens.push_str(" mrpack");
            4
        }
        _ => return None,
    };

    push_if(&mut tokens, "exchangeid", exch_id, 1);
    push_if(&mut tokens, "msgcounter", msg_counter, 1);
    if let Some(node_id) = src_node_id {
        let _ = core::fmt::Write::write_fmt(&mut tokens, format_args!(" srcnodeid {node_id}"));
    }

    Some(ProtocolDissection {
        protocol: Protocol::Matter,
        tokens,
        residual_payload: body.get(tlv_consumed..)?.to_vec(),
        explicit_transport: (transport == TransportProto::Tcp || transport.is_universal_carrier())
            .then_some(transport),
    })
}

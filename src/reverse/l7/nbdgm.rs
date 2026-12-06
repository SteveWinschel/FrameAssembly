//! NetBIOS Datagram Service (`nbdgm`, RFC 1001 / RFC 1002) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 1001 / RFC 1002 NetBIOS
//! Datagram Service (`nbdgm`) packets carried over UDP or universal L4 port `138`. Validates
//! datagram headers (`0x10..=0x14`), decodes Datagram ID (`dgmid`) and RFC 1001 First-Level
//! Encoded `srcname` / `dstname` strings, elides defaults, and preserves trailing user data in
//! `residual_payload`.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, push_if, sd_tp};

use super::nbss::decode_netbios_first_level;
use super::push_str_mod;

/// Dissects an RFC 1001 / RFC 1002 `nbdgm` PDU (`port == 138`).
pub(crate) fn dissect_nbdgm(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Udp || transport.is_universal_carrier())
        || (src_port != 138 && dst_port != 138)
        || payload.len() < 11
    {
        return None;
    }

    let explicit_tp = transport.is_universal_carrier().then_some(transport);
    let msg_type = payload[0];
    let dgm_id = be_u16(payload, 2);

    let mut tokens = String::from("nbdgm");
    let residual = match msg_type {
        0x10..=0x12 => {
            if payload.len() < 82 {
                return None;
            }
            let kw = match msg_type {
                0x11 => "directgroup",
                0x12 => "broadcast",
                _ => "directunique",
            };
            if kw != "directunique" {
                tokens.push(' ');
                tokens.push_str(kw);
            }
            push_if(&mut tokens, "dgmid", dgm_id, 1);
            let src_name = decode_netbios_first_level(payload.get(14..48)?)?;
            let dst_name = decode_netbios_first_level(payload.get(48..82)?)?;
            if src_name != "WORKSTATION" {
                push_str_mod(&mut tokens, "srcname", &src_name);
            }
            if dst_name != "SERVER" {
                push_str_mod(&mut tokens, "dstname", &dst_name);
            }
            let dgm_len = usize::from(be_u16(payload, 10));
            let end = 14usize.checked_add(dgm_len)?.min(payload.len());
            if end > 82 {
                payload.get(82..end)?.to_vec()
            } else {
                payload.get(82..)?.to_vec()
            }
        }
        0x13 => {
            tokens.push_str(" error");
            push_if(&mut tokens, "dgmid", dgm_id, 1);
            payload.get(11..)?.to_vec()
        }
        0x14 => {
            if payload.len() < 44 {
                return None;
            }
            tokens.push_str(" queryreq");
            push_if(&mut tokens, "dgmid", dgm_id, 1);
            let dst_name = decode_netbios_first_level(payload.get(10..44)?)?;
            if dst_name != "SERVER" {
                push_str_mod(&mut tokens, "dstname", &dst_name);
            }
            payload.get(44..)?.to_vec()
        }
        _ => return None,
    };

    Some(sd_tp(Protocol::Nbdgm, tokens, residual, explicit_tp))
}

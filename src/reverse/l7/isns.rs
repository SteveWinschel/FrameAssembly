//! Internet Storage Name Service (iSNS, RFC 4171) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `isns` packets on TCP or UDP port
//! `3205`. It validates the 12-byte RFC 4171 header (`version = 0x0001`, supported `function_id`
//! with optional `0x8000` reply bit, exact `pdu_length`), parses reply status codes and 4-byte
//! padded `iSCSI Name` TLVs (`tag = 32`), and preserves extra payload bytes in `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u16, checked_be_u32, push_str_if};

/// Dissects an RFC 4171 iSNSP message over TCP, UDP, or universal carriers on port `3205`.
pub(crate) fn dissect_isns(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let valid_tp = transport == TransportProto::Tcp
        || transport == TransportProto::Udp
        || transport.is_universal_carrier();
    if !valid_tp || !(src_port == 3205 || dst_port == 3205) || payload.len() < 12 {
        return None;
    }

    let ver = checked_be_u16(payload, 0)?;
    let func_id = checked_be_u16(payload, 2)?;
    let pdu_len = checked_be_u16(payload, 4)? as usize;
    let flags = checked_be_u16(payload, 6)?;
    let txid = checked_be_u16(payload, 8)?;
    let seqid = checked_be_u16(payload, 10)?;

    if ver != 0x0001
        || flags != 0x0C00
        || seqid != 0
        || payload.len() != 12usize.checked_add(pdu_len)?
    {
        return None;
    }

    let is_resp = (func_id & 0x8000) != 0;
    let base_fn = func_id & 0x7FFF;
    let fn_kw = match base_fn {
        0x0001 => "",
        0x0002 => " devattrqry",
        0x0003 => " devgetnext",
        0x0008 => " scn",
        _ => return None,
    };

    let mut pos = 12usize;
    if is_resp {
        if checked_be_u32(payload, pos)? != 0 {
            return None;
        }
        pos += 4;
    }

    let mut iscsi_name: Option<&str> = None;
    let mut residual = Vec::new();

    if pos + 8 <= payload.len() {
        let tag = checked_be_u32(payload, pos)?;
        let len = checked_be_u32(payload, pos + 4)? as usize;
        let tlv_end = pos.checked_add(8)?.checked_add(len)?;
        if tag == 32 && len > 0 && len.is_multiple_of(4) && tlv_end <= payload.len() {
            let val = payload.get(pos + 8..tlv_end)?;
            let nul = val.iter().position(|&b| b == 0)?;
            let name_bytes = val.get(..nul)?;
            if val.get(nul + 1..)?.iter().all(|&b| b == 0) {
                let name = core::str::from_utf8(name_bytes).ok()?;
                iscsi_name = Some(name);
                pos = tlv_end;
            }
        }
    }
    if pos < payload.len() {
        residual.extend_from_slice(payload.get(pos..)?);
    }
    iscsi_name?;

    let mut tokens = String::from("isns");
    tokens.push_str(fn_kw);
    if is_resp {
        tokens.push_str(" response");
    }
    push_if(&mut tokens, "txid", txid, 1);
    if let Some(name) = iscsi_name {
        push_str_if(
            &mut tokens,
            "iscsiname",
            name,
            "iqn.2026-01.org.example:target1",
        );
    }

    Some(ProtocolDissection {
        protocol: Protocol::Isns,
        tokens,
        residual_payload: residual,
        explicit_transport: (transport == TransportProto::Udp || transport.is_universal_carrier())
            .then_some(transport),
    })
}

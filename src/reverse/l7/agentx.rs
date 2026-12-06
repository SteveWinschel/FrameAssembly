//! Agent Extensibility Protocol (`agentx`, RFC 2741) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 2741 SNMP Agent Extensibility
//! (`agentx`) packets carried over TCP or UDP port `705`. Validates the 20-byte AgentX header
//! (`version == 1`), handles both big-endian (`0x10`) and little-endian byte orderings, decodes
//! PDU types (`open`, `close`, `register`, `notify`, `ping`, `response`), extracts 32-bit
//! `sessionid`, `transid`, `pktid`, and AgentX `oid` subtrees, elides default values, and
//! preserves trailing bytes cleanly in `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if, sd_tp};

/// Reads a 32-bit unsigned integer from `buf` at `off` in AgentX header byte order.
fn read_ax_u32(buf: &[u8], off: usize, big_endian: bool) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

/// Decodes an RFC 2741 AgentX OID starting at `off` inside `buf`.
fn decode_ax_oid(buf: &[u8], off: usize, big_endian: bool) -> Option<String> {
    let n_subid = usize::from(*buf.get(off)?);
    let prefix = *buf.get(off + 1)?;
    let sub_start = off.checked_add(4)?;
    let sub_end = sub_start.checked_add(n_subid.checked_mul(4)?)?;
    if sub_end > buf.len() || (n_subid == 0 && prefix == 0) {
        return None;
    }

    let mut parts: Vec<u32> = Vec::with_capacity(n_subid + 5);
    if prefix != 0 {
        parts.extend_from_slice(&[1, 3, 6, 1, u32::from(prefix)]);
    }
    for idx in 0..n_subid {
        parts.push(read_ax_u32(buf, sub_start + idx * 4, big_endian)?);
    }

    let mut out = String::new();
    for (idx, val) in parts.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        let _ = write!(out, "{val}");
    }
    Some(out)
}

/// Dissects an RFC 2741 `agentx` TCP or UDP PDU (`port == 705`).
pub(crate) fn dissect_agentx(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let valid_tp = transport == TransportProto::Tcp
        || transport == TransportProto::Udp
        || transport.is_universal_carrier();
    if !valid_tp || (src_port != 705 && dst_port != 705) || payload.len() < 20 {
        return None;
    }

    if payload[0] != 1 {
        return None;
    }
    let pdu_kw = match payload[1] {
        1 => "open",
        2 => "close",
        3 => "register",
        12 => "notify",
        13 => "ping",
        18 => "response",
        _ => return None,
    };

    let big_endian = (payload[2] & 0x10) != 0;
    let session_id = read_ax_u32(payload, 4, big_endian)?;
    let trans_id = read_ax_u32(payload, 8, big_endian)?;
    let pkt_id = read_ax_u32(payload, 12, big_endian)?;
    let plen = read_ax_u32(payload, 16, big_endian)? as usize;
    let pdu_end = 20usize.checked_add(plen)?;
    if pdu_end > payload.len() {
        return None;
    }

    let body = payload.get(20..pdu_end)?;
    let oid_opt = match payload[1] {
        1 | 3 if body.len() >= 8 => decode_ax_oid(body, 4, big_endian),
        12 if body.len() >= 8 => decode_ax_oid(body, 4, big_endian),
        _ => None,
    };

    let mut tokens = String::from("agentx");
    if pdu_kw != "open" {
        tokens.push(' ');
        tokens.push_str(pdu_kw);
    }
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "transid", trans_id, 1);
    push_if(&mut tokens, "pktid", pkt_id, 1);
    if let Some(oid) = oid_opt
        && oid != "1.3.6.1.4.1"
    {
        let _ = write!(tokens, " oid {oid}");
    }

    let explicit_tp =
        (transport == TransportProto::Udp || transport.is_universal_carrier()).then_some(transport);
    let residual = payload.get(pdu_end..)?.to_vec();
    Some(sd_tp(Protocol::Agentx, tokens, residual, explicit_tp))
}

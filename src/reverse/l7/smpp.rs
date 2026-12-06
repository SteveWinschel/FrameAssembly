//! Short Message Peer-to-Peer (SMPP v3.4) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `smpp` packets on TCP port `2775`.
//! It validates the 16-byte SMPP PDU header (`command_length == payload.len()`, known `command_id`
//! with optional `0x8000_0000` response bit, `command_status`, `sequence_number`), parses COctet
//! string parameters and `short_message` fields for `bind_transceiver`, `submit_sm`,
//! `deliver_sm`, `enquire_link`, and `unbind`, and emits minimal roundtrip-exact `.frasm` syntax.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u32, is_valid_raw_string_body, push_str_if, push_str_mod, quote_raw_str};

/// Reads a NUL-terminated UTF-8 COctet string from `buf`, returning `(text, rest)`.
fn read_cstr(buf: &[u8]) -> Option<(&str, &[u8])> {
    let nul = buf.iter().position(|&b| b == 0)?;
    let s = core::str::from_utf8(buf.get(..nul)?).ok()?;
    Some((s, buf.get(nul + 1..)?))
}

/// Dissects an SMPP v3.4 PDU over TCP or universal carriers on port `2775`.
pub(crate) fn dissect_smpp(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || !(src_port == 2775 || dst_port == 2775)
        || payload.len() < 16
    {
        return None;
    }

    let cmd_len = checked_be_u32(payload, 0)? as usize;
    if cmd_len != payload.len() {
        return None;
    }
    let cmd_id = checked_be_u32(payload, 4)?;
    let status = checked_be_u32(payload, 8)?;
    let seq_num = checked_be_u32(payload, 12)?;
    let is_resp = (cmd_id & 0x8000_0000) != 0;
    let base_cmd = cmd_id & 0x7FFF_FFFF;

    let cmd_kw = match base_cmd {
        0x0000_0009 => "bindtransceiver",
        0x0000_0004 => "submitsm",
        0x0000_0005 => "deliversm",
        0x0000_0015 => "enquirelink",
        0x0000_0006 => "unbind",
        _ => return None,
    };

    let body = payload.get(16..)?;
    let mut system_id: Option<&str> = None;
    let mut src_addr: Option<&str> = None;
    let mut dst_addr: Option<&str> = None;
    let mut message_txt: Option<&str> = None;
    let mut residual = Vec::new();

    match (base_cmd, is_resp) {
        (0x0000_0009, false) => {
            let (sys, rest) = read_cstr(body)?;
            if rest != b"pass\x00\x00\x34\x00\x00\x00" {
                return None;
            }
            system_id = Some(sys);
        }
        (0x0000_0009, true) => {
            if body.is_empty() {
                if status == 0 {
                    return None;
                }
            } else {
                let (sys, rest) = read_cstr(body)?;
                if !rest.is_empty() {
                    return None;
                }
                system_id = Some(sys);
            }
        }
        (0x0000_0004 | 0x0000_0005, false) => {
            if body.get(..3) != Some(&[0x00, 0x00, 0x00]) {
                return None;
            }
            let (src, rest1) = read_cstr(body.get(3..)?)?;
            if rest1.get(..2) != Some(&[0x00, 0x00]) {
                return None;
            }
            let (dst, rest2) = read_cstr(rest1.get(2..)?)?;
            if rest2.get(..9) != Some(&[0x00; 9]) {
                return None;
            }
            let sm_len = *rest2.get(9)? as usize;
            let msg_raw = rest2.get(10..)?;
            if msg_raw.len() != sm_len {
                return None;
            }
            src_addr = Some(src);
            dst_addr = Some(dst);
            if let Ok(s) = core::str::from_utf8(msg_raw)
                && !s.contains('\0')
                && is_valid_raw_string_body(s)
            {
                message_txt = Some(s);
            } else {
                residual.extend_from_slice(msg_raw);
            }
        }
        (0x0000_0004 | 0x0000_0005, true) => {
            let (msg_id, rest) = read_cstr(body)?;
            if !rest.is_empty() {
                return None;
            }
            message_txt = Some(msg_id);
        }
        (0x0000_0015 | 0x0000_0006, _) => {
            residual.extend_from_slice(body);
        }
        _ => return None,
    }

    let mut tokens = String::from("smpp");
    if cmd_kw != "enquirelink" {
        let _ = write!(tokens, " {cmd_kw}");
    }
    if is_resp {
        tokens.push_str(" response");
    }
    push_if(&mut tokens, "status", status, 0);
    push_if(&mut tokens, "seqnum", seq_num, 1);

    if let Some(sys) = system_id {
        let default_sys = if is_resp { "smsc" } else { "esme" };
        push_str_if(&mut tokens, "systemid", sys, default_sys);
    }
    if base_cmd == 0x0000_0004 && !is_resp {
        if let Some(src) = src_addr {
            push_str_if(&mut tokens, "srcaddr", src, "1001");
        }
        if let Some(dst) = dst_addr {
            push_str_if(&mut tokens, "dstaddr", dst, "2002");
        }
        if let Some(msg) = message_txt {
            push_str_if(&mut tokens, "message", msg, "hello");
        }
    } else if base_cmd == 0x0000_0005 && !is_resp {
        if let Some(src) = src_addr {
            push_str_if(&mut tokens, "srcaddr", src, "2002");
        }
        if let Some(dst) = dst_addr {
            push_str_if(&mut tokens, "dstaddr", dst, "1001");
        }
        if let Some(msg) = message_txt {
            push_str_if(&mut tokens, "message", msg, "hello");
        }
    } else if is_resp && let Some(msg_id) = message_txt {
        if status == 0 {
            let default_id = if base_cmd == 0x0000_0004 { "1" } else { "" };
            push_str_if(&mut tokens, "message", msg_id, default_id);
        } else if !msg_id.is_empty() {
            let quoted = quote_raw_str(msg_id);
            let _ = write!(tokens, " message \"{quoted}\"");
        }
    } else if !is_resp && let Some(msg) = message_txt {
        push_str_mod(&mut tokens, "message", msg);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Smpp,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}

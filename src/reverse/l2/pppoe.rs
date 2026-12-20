//! RFC 2516 PPP over Ethernet (`pppoe`, `0x8863` / `0x8864`) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 2516 PPPoE Discovery
//! (`EtherType = 0x8863`: `padi`, `pado`, `padr`, `pads`, `padt`) and PPPoE Session (`EtherType =
//! 0x8864`: `session`) frames. It extracts `sessionid`, Discovery TLV tags (`servicename`,
//! `acname`, `hostuniq`, `accookie`), and Session PPP Protocol IDs (`pppproto`), while preserving
//! non-default PPP payloads and unknown tags cleanly.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l2::pppoe::{
    DEFAULT_PPPOE_IPCP_STUB, DEFAULT_PPPOE_IPV4_STUB, DEFAULT_PPPOE_LCP_STUB,
};
use crate::reverse::l7::{checked_be_u16, quote_raw_str};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_hex, push_if, sd};

/// Decompiles an RFC 2516 PPPoE Discovery (`0x8863`) or Session (`0x8864`) payload.
pub(crate) fn dissect_pppoe(bytes: &[u8], ethertype: u16) -> ProtocolDissection {
    if bytes.len() < 6 || bytes[0] != 0x11 {
        return sd(Protocol::Pppoe, String::from("pppoe"), bytes.to_vec());
    }

    let code = bytes[1];
    let session_id = checked_be_u16(bytes, 2).unwrap_or(0);
    let payload_len = usize::from(checked_be_u16(bytes, 4).unwrap_or(0));
    let body_end = 6usize.saturating_add(payload_len).min(bytes.len());
    let body = bytes.get(6..body_end).unwrap_or(&[]);
    let trailing = bytes.get(body_end..).unwrap_or(&[]);

    if ethertype == 0x8864 || code == 0x00 {
        let mut tokens = String::from("pppoe session");
        push_if(&mut tokens, "sessionid", session_id, 1);
        if let Some(ppp_proto) = checked_be_u16(body, 0) {
            push_hex(&mut tokens, "pppproto", u64::from(ppp_proto), 0xC021, 4);
            let ppp_data = body.get(2..).unwrap_or(&[]);
            let is_default_stub = trailing.is_empty()
                && ((ppp_proto == 0xC021 && ppp_data == DEFAULT_PPPOE_LCP_STUB)
                    || (ppp_proto == 0x0021 && ppp_data == DEFAULT_PPPOE_IPV4_STUB)
                    || (ppp_proto == 0x8021 && ppp_data == DEFAULT_PPPOE_IPCP_STUB));
            let residual = if is_default_stub {
                Vec::new()
            } else {
                let mut combined = Vec::with_capacity(ppp_data.len() + trailing.len());
                combined.extend_from_slice(ppp_data);
                combined.extend_from_slice(trailing);
                combined
            };
            return sd(Protocol::Pppoe, tokens, residual);
        }
        let mut residual = Vec::with_capacity(body.len() + trailing.len());
        residual.extend_from_slice(body);
        residual.extend_from_slice(trailing);
        return sd(Protocol::Pppoe, tokens, residual);
    }

    let (stage_kw, def_sid): (&str, u16) = match code {
        0x09 => ("", 0),
        0x07 => ("pado", 0),
        0x19 => ("padr", 0),
        0x65 => ("pads", 1),
        0xA7 => ("padt", 1),
        _ => ("", 0),
    };

    let mut tokens = String::from("pppoe");
    if !stage_kw.is_empty() {
        let _ = write!(tokens, " {stage_kw}");
    }
    push_if(&mut tokens, "sessionid", session_id, def_sid);

    let mut offset = 0usize;
    let mut residual = Vec::new();
    while offset + 4 <= body.len() {
        let Some(tag_type) = checked_be_u16(body, offset) else {
            break;
        };
        let Some(tag_len) = checked_be_u16(body, offset + 2) else {
            break;
        };
        let Some(end) = offset
            .checked_add(4)
            .and_then(|start| start.checked_add(usize::from(tag_len)))
        else {
            break;
        };
        let Some(value) = body.get(offset + 4..end) else {
            break;
        };
        let raw_tag = body.get(offset..end).unwrap_or(&[]);
        offset = end;

        match tag_type {
            0x0101 => {
                if let Ok(text) = core::str::from_utf8(value) {
                    if code == 0xA7 || !text.is_empty() {
                        let _ = write!(tokens, " servicename \"{}\"", quote_raw_str(text));
                    }
                } else {
                    residual.extend_from_slice(raw_tag);
                }
            }
            0x0102 => {
                if let Ok(text) = core::str::from_utf8(value) {
                    if code != 0x07 || text != "ac01" {
                        let _ = write!(tokens, " acname \"{}\"", quote_raw_str(text));
                    }
                } else {
                    residual.extend_from_slice(raw_tag);
                }
            }
            0x0103 => {
                let _ = write!(tokens, " hostuniq \"{}\"", bytes_to_hex_lower(value));
            }
            0x0104 => {
                let _ = write!(tokens, " accookie \"{}\"", bytes_to_hex_lower(value));
            }
            _ => residual.extend_from_slice(raw_tag),
        }
    }

    if let Some(tail) = body.get(offset..) {
        residual.extend_from_slice(tail);
    }
    residual.extend_from_slice(trailing);

    sd(Protocol::Pppoe, tokens, residual)
}

//! NetBIOS Session Service (`nbss`, RFC 1001 / RFC 1002) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 1001 / RFC 1002 NetBIOS
//! Session Service (`nbss`) packets carried over TCP or universal L4 port `139`. Validates NBSS
//! message framing (`0x81..=0x85` and `0x00` non-SMB session messages), decodes RFC 1001
//! First-Level Encoded `calledname` and `callingname` labels, elides default values, and
//! preserves trailing bytes cleanly in `residual_payload`.

use alloc::string::{String, ToString};

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, sd_tp};

use super::push_str_mod;

/// Decodes a 34-byte RFC 1001 First-Level Encoded NetBIOS name into a trimmed ASCII string.
pub(crate) fn decode_netbios_first_level(raw: &[u8]) -> Option<String> {
    if raw.len() != 34 || raw[0] != 0x20 || raw[33] != 0x00 {
        return None;
    }
    let mut name_buf = [0u8; 16];
    for (idx, slot) in name_buf.iter_mut().enumerate() {
        let hi = *raw.get(1 + idx * 2)?;
        let lo = *raw.get(2 + idx * 2)?;
        if !(b'A'..=b'P').contains(&hi) || !(b'A'..=b'P').contains(&lo) {
            return None;
        }
        *slot = ((hi - b'A') << 4) | (lo - b'A');
    }
    let s = core::str::from_utf8(&name_buf[..15]).ok()?;
    Some(s.trim_end_matches(' ').to_string())
}

/// Dissects an RFC 1001 / RFC 1002 `nbss` PDU (`port == 139`).
pub(crate) fn dissect_nbss(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || (src_port != 139 && dst_port != 139)
        || payload.len() < 4
    {
        return None;
    }

    let explicit_tp = transport.is_universal_carrier().then_some(transport);
    let msg_type = payload[0];
    let msg_len = (usize::from(payload[1] & 0x01) << 16) | usize::from(be_u16(payload, 2));

    let mut tokens = String::from("nbss");
    let end = match msg_type {
        0x81 => {
            if msg_len < 68 || payload.len() < 4 + msg_len {
                return None;
            }
            let called = decode_netbios_first_level(payload.get(4..38)?)?;
            let calling = decode_netbios_first_level(payload.get(38..72)?)?;
            if called != "SERVER" {
                push_str_mod(&mut tokens, "calledname", &called);
            }
            if calling != "CLIENT" {
                push_str_mod(&mut tokens, "callingname", &calling);
            }
            4 + msg_len
        }
        0x82 if msg_len == 0 => {
            tokens.push_str(" posresp");
            4
        }
        0x83 if msg_len == 1 && payload.len() >= 5 => {
            tokens.push_str(" negresp");
            5
        }
        0x84 if msg_len == 6 && payload.len() >= 10 => {
            tokens.push_str(" retarget");
            10
        }
        0x85 if msg_len == 0 => {
            tokens.push_str(" keepalive");
            4
        }
        0x00 => {
            // Defer encapsulated `\xFFSMB` / `\xFESMB` session messages to SMB dissectors.
            if matches!(payload.get(4..8), Some(b"\xFFSMB" | b"\xFESMB")) {
                return None;
            }
            let end = 4usize.checked_add(msg_len)?;
            if end > payload.len() {
                return None;
            }
            tokens.push_str(" message");
            let residual = payload.get(4..end)?.to_vec();
            return Some(sd_tp(Protocol::Nbss, tokens, residual, explicit_tp));
        }
        _ => return None,
    };

    let residual = payload.get(end..)?.to_vec();
    Some(sd_tp(Protocol::Nbss, tokens, residual, explicit_tp))
}

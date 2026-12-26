//! Extensible Authentication Protocol over LAN (EAPOL, IEEE 802.1X) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 802.1X Port-Based
//! Network Access Control (`eapol`, EtherType `0x888E`) frames in FrameAssembly. It decodes the
//! protocol version (`version`), packet type (`eappacket`, `start`, `logoff`, `key`), embedded
//! RFC 3748 EAP header fields (`eapcode`, `eapid`, `eapmethod`), and UTF-8 Identity strings
//! (`identity`) while preserving any trailing authentication bytes as residual payload.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u16, escape_frasm_string, is_valid_raw_string_body, push_if, sd,
};

/// Decompiles an IEEE 802.1X `eapol` frame (`0x888E`) into a [`ProtocolDissection`].
pub(crate) fn dissect_eapol(bytes: &[u8]) -> ProtocolDissection {
    if bytes.len() < 4 {
        return sd(Protocol::Eapol, String::from("eapol"), bytes.to_vec());
    }
    let body_len = (be_u16(bytes, 2) as usize).min(bytes.len().saturating_sub(4));
    let body = bytes.get(4..4 + body_len).unwrap_or(&[]);
    let mut tokens = String::from("eapol");
    push_if(
        &mut tokens,
        "version",
        bytes.first().copied().unwrap_or(1),
        1,
    );
    match bytes.get(1).copied().unwrap_or(0) {
        1 => return sd(Protocol::Eapol, format!("{tokens} start"), body.to_vec()),
        2 => return sd(Protocol::Eapol, format!("{tokens} logoff"), body.to_vec()),
        3 => return sd(Protocol::Eapol, format!("{tokens} key"), body.to_vec()),
        _ => tokens.push_str(" eappacket"),
    }
    let mut residual = Vec::new();
    if body.len() >= 4 {
        let eap_code = body.first().copied().unwrap_or(1);
        push_if(&mut tokens, "eapcode", eap_code, 1);
        push_if(&mut tokens, "eapid", body.get(1).copied().unwrap_or(1), 1);
        if (eap_code == 1 || eap_code == 2) && body.len() >= 5 {
            let eap_method = body.get(4).copied().unwrap_or(1);
            push_if(&mut tokens, "eapmethod", eap_method, 1);
            let tail = body.get(5..).unwrap_or(&[]);
            if eap_method == 1
                && let Ok(identity) = core::str::from_utf8(tail)
            {
                let escaped = if is_valid_raw_string_body(identity) {
                    identity.to_string()
                } else {
                    escape_frasm_string(identity)
                };
                if !escaped.is_empty() {
                    let _ = write!(tokens, " identity \"{escaped}\"");
                }
            } else {
                residual.extend_from_slice(tail);
            }
        } else if let Some(tail) = body.get(4..)
            && !tail.is_empty()
        {
            residual.extend_from_slice(tail);
        }
    }
    sd(Protocol::Eapol, tokens, residual)
}

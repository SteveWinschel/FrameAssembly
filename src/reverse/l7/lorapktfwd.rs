//! Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) (`lorapktfwd`) reverse decompiler.
//!
//! Standard: Semtech GWMP v2 Spec (<https://github.com/Lora-net/packet_forwarder/blob/master/PROTOCOL.TXT>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::lorapktfwd::{DEFAULT_GWEUI, DEFAULT_JSON};
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::escape_frasm_string;

/// Attempts to dissect a `lorapktfwd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lorapktfwd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let protover = *payload.first()?;
    let token = c_be_u16(payload, 1)?;
    let ident = *payload.get(3)?;
    if !(1..=2).contains(&protover) || ident > 5 {
        return None;
    }

    let mut out = String::from("lorapktfwd");
    if protover != 2 {
        let _ = write!(out, " protover {protover}");
    }
    if token != 0x1234 {
        let _ = write!(out, " token 0x{token:04x}");
    }
    if ident != 0 {
        let _ = write!(out, " ident {ident}");
    }

    let residual_payload = if ident == 1 || ident == 4 {
        payload.get(4..).unwrap_or(&[]).to_vec()
    } else {
        if payload.len() < 12 {
            return None;
        }
        push_bytes_if(&mut out, "gweui", payload.get(4..12)?, DEFAULT_GWEUI);
        let tail = payload.get(12..)?;
        if ident == 0 {
            if tail.starts_with(DEFAULT_JSON.as_bytes()) {
                tail.get(DEFAULT_JSON.len()..).unwrap_or(&[]).to_vec()
            } else if tail.is_empty() {
                out.push_str(" jsondata \"\"");
                Vec::new()
            } else {
                let s = core::str::from_utf8(tail).ok()?;
                let _ = write!(out, " jsondata \"{}\"", escape_frasm_string(s));
                Vec::new()
            }
        } else if !tail.is_empty() {
            let s = core::str::from_utf8(tail).ok()?;
            let _ = write!(out, " jsondata \"{}\"", escape_frasm_string(s));
            Vec::new()
        } else {
            Vec::new()
        }
    };

    Some(ProtocolDissection {
        protocol: Protocol::Lorapktfwd,
        tokens: out,
        residual_payload,
        explicit_transport: None,
    })
}

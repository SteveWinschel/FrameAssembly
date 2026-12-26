//! Terrestrial Trunked Radio (TETRA) (`tetra`) reverse decompiler.
//!
//! Standard: ETSI EN 300 392-2 TETRA over UDP (UDP 7074).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `tetra` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tetra(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let hdr = payload.get(..20)?;
    let extra = payload.get(20..)?;
    if (*hdr.first()? & 0x08) != 0 || hdr.get(14..20)? != [0u8; 6] {
        return None;
    }
    if hdr == [0u8; 20] && extra.is_empty() {
        return Some(ProtocolDissection {
            protocol: Protocol::Tetra,
            tokens: String::from("tetra"),
            residual_payload: alloc::vec::Vec::new(),
            explicit_transport: None,
        });
    }

    let ch = (*hdr.first()? >> 4) & 0x0f;
    let pdu = *hdr.first()? & 0x07;
    let addr = *hdr.get(1)?;
    let ssi =
        (u32::from(*hdr.get(2)?) << 16) | (u32::from(*hdr.get(3)?) << 8) | u32::from(*hdr.get(4)?);
    let mcc = c_be_u16(hdr, 5)?;
    let mnc = c_be_u16(hdr, 7)?;
    let la = c_be_u16(hdr, 9)?;
    let cc = *hdr.get(11)?;
    let ts = *hdr.get(12)?;
    let fn_num = *hdr.get(13)?;

    let mut tokens = String::from("tetra");
    push_if(&mut tokens, "channeltype", ch, 0);
    push_if(&mut tokens, "pdutype", pdu, 0);
    push_if(&mut tokens, "addrtype", addr, 0);
    push_if(&mut tokens, "ssi", ssi, 0);
    push_if(&mut tokens, "mcc", mcc, 0);
    push_if(&mut tokens, "mnc", mnc, 0);
    push_if(&mut tokens, "la", la, 0);
    push_if(&mut tokens, "colourcode", cc, 0);
    push_if(&mut tokens, "timeslot", ts, 0);
    push_if(&mut tokens, "framenum", fn_num, 0);
    push_bytes_if(&mut tokens, "bodyhex", extra, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tetra,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}

//! ESA Enhanced Header Space (EHS) (`ehs`) reverse decompiler.
//!
//! Standard: NASA/ESA Enhanced HOSC System (EHS) Protocol.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::ehs::HEADER_LEN;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `ehs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ehs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < HEADER_LEN || payload.get(4..HEADER_LEN) != Some(&[0u8; 12]) {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let mission = *payload.get(2)?;
    let proto = *payload.get(3)?;
    let version = b0 >> 4;
    let project = b0 & 0x0F;
    let supportmode = b1 >> 4;
    let datamode = b1 & 0x0F;

    let mut out = String::from("ehs");
    push_if(&mut out, "version", version, 2);
    push_if(&mut out, "project", project, 0);
    push_if(&mut out, "supportmode", supportmode, 0);
    push_if(&mut out, "datamode", datamode, 0);
    push_if(&mut out, "mission", mission, 0);
    push_if(&mut out, "proto", proto, 0);
    let body = payload.get(HEADER_LEN..).unwrap_or(&[]);
    push_bytes_if(&mut out, "body", body, &[]);
    Some(sd(Protocol::Ehs, out, Vec::new()))
}

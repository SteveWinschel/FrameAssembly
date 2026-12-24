//! IS-IS over IPv4 (`isisipv4`) reverse decompiler.
//!
//! Standard: RFC 5303 / ISO/IEC 10589 (IANA 124).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `isisipv4` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_isisipv4(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let irpd = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    let version = *payload.get(2)?;
    let idlen = *payload.get(3)?;
    let pdutype = *payload.get(4)?;
    let circtype = *payload.get(8)?;
    let sysid = payload.get(9..15)?;
    let holdtime = c_be_u16(payload, 15)?;
    let pdulen = c_be_u16(payload, 17)?;
    let localcid = *payload.get(19)?;
    let mut tokens = String::from("isisipv4");
    push_if(&mut tokens, "irpd", irpd, 0x83);
    push_if(&mut tokens, "hdrlen", hdrlen, 20);
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "idlen", idlen, 0);
    push_if(&mut tokens, "pdutype", pdutype, 17);
    push_if(&mut tokens, "circtype", circtype, 3);
    push_bytes_if(
        &mut tokens,
        "sysid",
        sysid,
        &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    push_if(&mut tokens, "holdtime", holdtime, 10);
    push_if(&mut tokens, "pdulen", pdulen, 20);
    push_if(&mut tokens, "localcid", localcid, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Isisipv4,
        tokens,
        residual_payload: payload.get(20..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

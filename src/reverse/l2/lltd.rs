//! Link Layer Topology Discovery (LLTD) (`lltd`) reverse decompiler.
//!
//! Standard: Microsoft LLTD Protocol Specification (MS-LLTD).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `lltd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lltd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22 {
        return None;
    }
    let ver = *payload.first()?;
    let tos = *payload.get(1)?;
    let res = *payload.get(2)?;
    let func = *payload.get(3)?;
    let d = payload.get(4..10)?;
    let s = payload.get(10..16)?;
    let realdst = [d[0], d[1], d[2], d[3], d[4], d[5]];
    let realsrc = [s[0], s[1], s[2], s[3], s[4], s[5]];
    let seqnum = c_be_u16(payload, 16)?;
    let gennum = c_be_u16(payload, 18)?;
    let numstations = c_be_u16(payload, 20)?;
    let mut tokens = String::from("lltd");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "tos", tos, 0);
    push_if(&mut tokens, "reserved", res, 0);
    push_if(&mut tokens, "function", func, 0);
    push_mac_if(&mut tokens, "realdst", realdst, [0; 6]);
    push_mac_if(
        &mut tokens,
        "realsrc",
        realsrc,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "gennum", gennum, 0);
    push_if(&mut tokens, "numstations", numstations, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Lltd,
        tokens,
        residual_payload: payload.get(22..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

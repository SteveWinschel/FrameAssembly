//! DEC Spanning Tree Protocol (DEC STP) (`decstp`) reverse decompiler.
//!
//! Standard: DEC Bridge Protocol (pre-IEEE 802.1D).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `decstp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_decstp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 27 {
        return None;
    }
    let protoid = *payload.first()?;
    let ver = *payload.get(1)?;
    let bpdutype = *payload.get(2)?;
    let flags = *payload.get(3)?;
    let rootprio = c_be_u16(payload, 4)?;
    let rm = payload.get(6..12)?;
    let rootmac = [rm[0], rm[1], rm[2], rm[3], rm[4], rm[5]];
    let rootcost = c_be_u16(payload, 12)?;
    let bridgeprio = c_be_u16(payload, 14)?;
    let bm = payload.get(16..22)?;
    let bridgemac = [bm[0], bm[1], bm[2], bm[3], bm[4], bm[5]];
    let portid = *payload.get(22)?;
    let msgage = *payload.get(23)?;
    let maxage = *payload.get(24)?;
    let hellotime = *payload.get(25)?;
    let fwddelay = *payload.get(26)?;
    let mut tokens = String::from("decstp");
    push_hex(&mut tokens, "protoid", u64::from(protoid), 0x81, 2);
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "bpdutype", bpdutype, 2);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "rootprio", rootprio, 32768);
    push_mac_if(
        &mut tokens,
        "rootmac",
        rootmac,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_if(&mut tokens, "rootcost", rootcost, 0);
    push_if(&mut tokens, "bridgeprio", bridgeprio, 32768);
    push_mac_if(
        &mut tokens,
        "bridgemac",
        bridgemac,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_if(&mut tokens, "portid", portid, 1);
    push_if(&mut tokens, "msgage", msgage, 0);
    push_if(&mut tokens, "maxage", maxage, 20);
    push_if(&mut tokens, "hellotime", hellotime, 2);
    push_if(&mut tokens, "fwddelay", fwddelay, 15);
    let consumed = 28usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Decstp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

//! Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`) reverse decompiler.
//!
//! Standard: Juniper ScreenOS NSRP (EtherType 0x8133).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect an `nsrp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nsrp(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    if body.get(8..)?.iter().any(|&b| b != 0) {
        return None;
    }
    let version = body[0];
    let msgtype = body[1];
    let clusterid = body[2];
    let vsdgrp = body[3];
    let memberid = body[4];
    let encflags = body[5];
    let nsrplen = u16::from_be_bytes(body.get(6..8)?.try_into().ok()?);

    let mut tokens = String::from("nsrp");
    if version != 1 {
        let _ = write!(tokens, " version {version}");
    }
    if msgtype != 1 {
        let _ = write!(tokens, " msgtype {msgtype}");
    }
    if clusterid != 0 {
        let _ = write!(tokens, " clusterid {clusterid}");
    }
    if vsdgrp != 0 {
        let _ = write!(tokens, " vsdgrp {vsdgrp}");
    }
    if memberid != 1 {
        let _ = write!(tokens, " memberid {memberid}");
    }
    if encflags != 0 {
        let _ = write!(tokens, " encflags {encflags}");
    }
    if nsrplen != 0x10 {
        let _ = write!(tokens, " nsrplen {nsrplen}");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Nsrp,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

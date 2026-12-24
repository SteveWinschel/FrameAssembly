//! Check Point High Availability Protocol (CPHA) (`cpha`) reverse decompiler.
//!
//! Standard: Check Point ClusterXL CPHA (UDP 8116).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `cpha` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cpha(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let magic = c_be_u16(payload, 0)?;
    let ver = *payload.get(2)?;
    let opcode = *payload.get(3)?;
    let clusterid = c_be_u16(payload, 4)?;
    let memberid = c_be_u16(payload, 6)?;
    let state = *payload.get(8)?;
    let prio = *payload.get(9)?;
    let ifnum = c_be_u16(payload, 10)?;
    let seqno = c_be_u32(payload, 12)?;
    let seed = c_be_u32(payload, 16)?;
    let mut tokens = String::from("cpha");
    push_hex(&mut tokens, "magic", u64::from(magic), 0x1A90, 4);
    push_if(&mut tokens, "version", ver, 6);
    push_if(&mut tokens, "opcode", opcode, 1);
    push_if(&mut tokens, "clusterid", clusterid, 0);
    push_if(&mut tokens, "memberid", memberid, 0);
    push_if(&mut tokens, "state", state, 0);
    push_if(&mut tokens, "priority", prio, 0);
    push_if(&mut tokens, "ifnum", ifnum, 0);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_if(&mut tokens, "seed", seed, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Cpha,
        tokens,
        residual_payload: payload.get(24..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

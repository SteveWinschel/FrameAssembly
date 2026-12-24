//! IEEE 1722 Non-Time-Synchronous Control Format (`ntscf`) reverse decompiler.
//!
//! Standard: IEEE 1722-2016 Clause 9.3 (AVTP subtype 0x82).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `ntscf` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ntscf(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::ntscf::DEFAULT_BODY;
    if payload.len() < 12 || payload.first().copied() != Some(0x82) {
        return None;
    }
    let seqnum = *payload.get(3)?;
    let sid = payload.get(4..12)?;
    let mut tokens = String::from("ntscf");
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_bytes_if(&mut tokens, "streamid", sid, &[0u8; 8]);
    let resid_start = if payload.len() >= def.len()
        && payload.get(1..3) == def.get(1..3)
        && payload.get(12..def.len()) == def.get(12..def.len())
    {
        def.len()
    } else {
        12usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Ntscf,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

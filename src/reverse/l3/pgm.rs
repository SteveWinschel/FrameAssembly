//! Pragmatic General Multicast (PGM) (`pgm`) reverse decompiler.
//!
//! Standard: RFC 3208.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `pgm` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pgm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 36 {
        return None;
    }
    let sport = c_be_u16(payload, 0)?;
    let dport = c_be_u16(payload, 2)?;
    let msgtype = *payload.get(4)?;
    let optflags = *payload.get(5)?;
    let gsi = payload.get(8..14)?;
    let tsdu = c_be_u16(payload, 14)?;
    let seqno = c_be_u32(payload, 16)?;
    let trail = c_be_u32(payload, 20)?;
    let lead = c_be_u32(payload, 24)?;
    let wire_csum = c_be_u16(payload, 6)?;
    let mut tokens = String::from("pgm");
    push_if(&mut tokens, "sport", sport, 12345);
    push_if(&mut tokens, "dport", dport, 5000);
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_hex(&mut tokens, "optflags", u64::from(optflags), 0, 2);
    let mut copy = payload.to_vec();
    if let Some(c) = copy.get_mut(6..8) {
        c.copy_from_slice(&[0, 0]);
    }
    let expected = crate::builders::carriers::internet_checksum(&copy);
    if wire_csum != expected {
        push_hex(
            &mut tokens,
            "checksum",
            u64::from(wire_csum),
            u64::from(expected),
            4,
        );
    }
    push_bytes_if(
        &mut tokens,
        "gsi",
        gsi,
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
    );
    push_if(&mut tokens, "tsdu", tsdu, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    push_if(&mut tokens, "trail", trail, 0);
    push_if(&mut tokens, "lead", lead, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Pgm,
        tokens,
        residual_payload: payload.get(36..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

//! Trapeze Access Point Access Protocol (TAPA) (`tapa`) reverse decompiler.
//!
//! Standard: Trapeze Networks / Juniper Mobility TAPA (UDP 5000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_mac_if};

/// Reads a 6-byte MAC address safely from `b` at `off`.
fn read_mac(b: &[u8], off: usize) -> Option<[u8; 6]> {
    let s = b.get(off..off.checked_add(6)?)?;
    Some([s[0], s[1], s[2], s[3], s[4], s[5]])
}

/// Attempts to dissect a `tapa` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tapa(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 26 {
        return None;
    }
    let b0 = *payload.first()?;
    let tapatype = *payload.get(1)?;
    if matches!((b0, tapatype), (0x50, 0x00) | (0xD0, 0x00)) || !(1..=6).contains(&tapatype) {
        return None;
    }
    let tapaver = b0 >> 4;
    let tapafive = b0 & 0x0F;
    let zeroes = payload.get(2..10)?;
    let tdstmac = read_mac(payload, 10)?;
    let tsrcmac = read_mac(payload, 16)?;
    let tapaseq = c_be_u16(payload, 22)?;
    let tapalen = c_be_u16(payload, 24)?;
    let bodyhex = payload.get(26..)?;

    let mut tokens = String::from("tapa");
    push_if(&mut tokens, "tapaver", tapaver, 0);
    push_if(&mut tokens, "tapafive", tapafive, 0);
    push_if(&mut tokens, "tapatype", tapatype, 1);
    push_bytes_if(
        &mut tokens,
        "zeroes",
        zeroes,
        &[0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00],
    );
    push_mac_if(&mut tokens, "tdstmac", tdstmac, [0; 6]);
    push_mac_if(&mut tokens, "tsrcmac", tsrcmac, [0; 6]);
    push_if(&mut tokens, "tapaseq", tapaseq, 0);
    push_if(&mut tokens, "tapalen", tapalen, 0);
    push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[0u8; 6]);

    Some(ProtocolDissection {
        protocol: Protocol::Tapa,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}

//! Cisco Group Management Protocol (CGMP) (`cgmp`) reverse decompiler.
//!
//! Standard: Cisco CGMP Specification (EtherType 0x2001 / SNAP 00:00:0C:2001).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `cgmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cgmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let msgtype = b0 & 0x0F;
    let res = u16::from_be_bytes([*payload.get(1)?, *payload.get(3)?]);
    let count = *payload.get(2)?;
    let g = payload.get(4..10)?;
    let u = payload.get(10..16)?;
    let gda = [g[0], g[1], g[2], g[3], g[4], g[5]];
    let usa = [u[0], u[1], u[2], u[3], u[4], u[5]];
    let mut tokens = String::from("cgmp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_hex(&mut tokens, "reserved", u64::from(res), 0, 4);
    push_if(&mut tokens, "count", count, 1);
    push_mac_if(
        &mut tokens,
        "gda",
        gda,
        [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01],
    );
    push_mac_if(
        &mut tokens,
        "usa",
        usa,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    let mut consumed = 16usize;
    if count >= 2 && payload.len() >= 28 {
        let g2 = payload.get(16..22)?;
        let u2 = payload.get(22..28)?;
        push_mac_if(
            &mut tokens,
            "gda2",
            [g2[0], g2[1], g2[2], g2[3], g2[4], g2[5]],
            [0; 6],
        );
        push_mac_if(
            &mut tokens,
            "usa2",
            [u2[0], u2[1], u2[2], u2[3], u2[4], u2[5]],
            [0; 6],
        );
        consumed = 28;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Cgmp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

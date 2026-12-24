//! MikroTik MAC-Telnet (`mactelnet`) reverse decompiler.
//!
//! Standard: MikroTik RouterOS MAC-Telnet (UDP 20561).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `mactelnet` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mactelnet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22 {
        return None;
    }
    let ver = *payload.first()?;
    let pkttype = *payload.get(1)?;
    let sm = payload.get(2..8)?;
    let dm = payload.get(8..14)?;
    let sid = c_be_u16(payload, 14)?;
    let ctype = c_be_u16(payload, 16)?;
    let counter = c_be_u32(payload, 18)?;
    let mut tokens = String::from("mactelnet");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_mac_if(
        &mut tokens,
        "srcmacval",
        [sm[0], sm[1], sm[2], sm[3], sm[4], sm[5]],
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_mac_if(
        &mut tokens,
        "dstmacval",
        [dm[0], dm[1], dm[2], dm[3], dm[4], dm[5]],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    push_if(&mut tokens, "sessionid", sid, 1);
    push_hex(&mut tokens, "clienttype", u64::from(ctype), 0x0015, 4);
    push_if(&mut tokens, "counter", counter, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Mactelnet,
        tokens,
        residual_payload: payload.get(22..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

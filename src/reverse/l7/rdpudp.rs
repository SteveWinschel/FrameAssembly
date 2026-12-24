//! UDP Remote Desktop Protocol (RDP-UDP) (`rdpudp`) reverse decompiler.
//!
//! Standard: MS-RDPEUDP (Microsoft RDP UDP Transport, UDP 3389).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `rdpudp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rdpudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let snsourceack = c_be_u32(payload, 0)?;
    let uflags = c_be_u16(payload, 4)?;

    let mut tokens = String::from("rdpudp");
    push_if(&mut tokens, "snsourceack", snsourceack, u32::MAX);
    push_if(&mut tokens, "uflags", uflags, 1);

    let body = if payload.len() >= 20 && matches!(c_be_u16(payload, 16), Some(1) | Some(2)) {
        let sninitial = c_be_u32(payload, 6)?;
        let receivewin = c_be_u16(payload, 10)?;
        let mtu = c_be_u16(payload, 12)?;
        let downstreammtu = c_be_u16(payload, 14)?;
        let version = c_be_u16(payload, 16)?;
        let clen = usize::from(c_be_u16(payload, 18)?);
        let cend = 20usize.checked_add(clen)?;
        let cookiehash = payload.get(20..cend)?;
        push_if(&mut tokens, "sninitial", sninitial, 0);
        push_if(&mut tokens, "receivewin", receivewin, 0);
        push_if(&mut tokens, "mtu", mtu, 0);
        push_if(&mut tokens, "downstreammtu", downstreammtu, 0);
        push_if(&mut tokens, "version", version, 1);
        push_bytes_if(&mut tokens, "cookiehash", cookiehash, &[]);
        payload.get(cend..)?
    } else {
        payload.get(6..)?
    };
    push_bytes_if(&mut tokens, "bodyhex", body, &[0u8; 16]);

    Some(ProtocolDissection {
        protocol: Protocol::Rdpudp,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}

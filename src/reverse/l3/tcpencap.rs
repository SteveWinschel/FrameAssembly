//! TCP Encapsulation of IPsec Packets (`tcpencap`) reverse decompiler.
//!
//! Standard: RFC 8229 (TCP port 4500).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `tcpencap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tcpencap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::tcpencap::DEFAULT_BODY;
    if payload.len() < 10 || usize::from(c_be_u16(payload, 0)?) != payload.len() {
        return None;
    }
    let spi = c_be_u32(payload, 2)?;
    let seq = c_be_u32(payload, 6)?;
    let mut tokens = String::from("tcpencap");
    push_if(&mut tokens, "spi", spi, 0x1122_3344);
    push_if(&mut tokens, "seq", seq, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(10..def.len()) == def.get(10..def.len()) {
            def.len()
        } else {
            10usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Tcpencap,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

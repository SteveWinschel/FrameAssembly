//! UDP Encapsulation of IPsec Packets (NAT-T) (`udpencap`) reverse decompiler.
//!
//! Standard: RFC 3948 (UDP port 4500, non-zero SPI).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `udpencap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_udpencap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::udpencap::DEFAULT_BODY;
    if payload.len() < 8 {
        return None;
    }
    let spi = c_be_u32(payload, 0)?;
    if spi == 0 {
        return None;
    }
    let seq = c_be_u32(payload, 4)?;
    let mut tokens = String::from("udpencap");
    push_if(&mut tokens, "spi", spi, 0x1122_3344);
    push_if(&mut tokens, "seq", seq, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(8..def.len()) == def.get(8..def.len()) {
            def.len()
        } else {
            8usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Udpencap,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

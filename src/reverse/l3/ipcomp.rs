//! IP Payload Compression Protocol (IPComp) (`ipcomp`) reverse decompiler.
//!
//! Standard: RFC 3173.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `ipcomp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipcomp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let nexthdr = *payload.first()?;
    let flags = *payload.get(1)?;
    let cpi = c_be_u16(payload, 2)?;
    let data = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("ipcomp");
    push_if(&mut tokens, "nexthdr", nexthdr, 17);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "cpi", cpi, 2);
    if data.is_empty() {
        tokens.push_str(" raw 1");
    } else {
        push_bytes_if(&mut tokens, "compdata", data, &[0, 1, 2, 3, 4, 5]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ipcomp,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}

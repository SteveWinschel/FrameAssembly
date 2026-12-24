//! Source Demand Routing Protocol (SDRP) (`sdrp`) reverse decompiler.
//!
//! Standard: RFC 1940 (IANA 42).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `sdrp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sdrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let nxthdr = *payload.first()?;
    let hdrext = *payload.get(1)?;
    let flags = *payload.get(2)?;
    let routelen = *payload.get(3)?;
    let pointer = c_be_u16(payload, 6)?;
    let routedata = payload.get(8..).unwrap_or(&[]);
    let mut tokens = String::from("sdrp");
    push_if(&mut tokens, "nxthdr", nxthdr, 59);
    push_if(&mut tokens, "hdrext", hdrext, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "routelen", routelen, 0);
    push_if(&mut tokens, "pointer", pointer, 8);
    push_bytes_if(&mut tokens, "routedata", routedata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Sdrp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}

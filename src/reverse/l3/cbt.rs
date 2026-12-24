//! Core-Based Trees (CBTv2) Multicast Routing (`cbt`) reverse decompiler.
//!
//! Standard: RFC 2189 (IANA 7).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `cbt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cbt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::cbt::DEFAULT_BODY;
    if payload.len() < 6 {
        return None;
    }
    let version = *payload.first()?;
    let mtype = *payload.get(1)?;
    let reserved = c_be_u16(payload, 2)?;
    let wire_csum = c_be_u16(payload, 4)?;
    let mut tmp = payload.to_vec();
    tmp[4] = 0;
    tmp[5] = 0;
    let calc_csum = crate::builders::carriers::internet_checksum(&tmp);
    let cbtdata = payload.get(6..).unwrap_or(&[]);
    let mut tokens = String::from("cbt");
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "mtype", mtype, 0);
    push_if(&mut tokens, "reserved", reserved, 0);
    if wire_csum != calc_csum && wire_csum != 0 {
        push_if(&mut tokens, "checksum", wire_csum, 0);
    }
    push_bytes_if(&mut tokens, "cbtdata", cbtdata, &def[6..]);
    Some(ProtocolDissection {
        protocol: Protocol::Cbt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}

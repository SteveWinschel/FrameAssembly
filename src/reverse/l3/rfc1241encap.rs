//! IP Encapsulation Header (RFC 1241) (`rfc1241encap`) reverse decompiler.
//!
//! Standard: RFC 1241 (IANA 98).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `rfc1241encap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rfc1241encap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::rfc1241encap::DEFAULT_BODY;
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let version = (b0 >> 4) & 0x0F;
    let hdrlen = b0 & 0x0F;
    let mtype = (b1 >> 4) & 0x0F;
    let reason = b1 & 0x0F;
    let wire_csum = c_be_u16(payload, 2)?;
    let mut hdr = payload.get(..8)?.to_vec();
    hdr[2] = 0;
    hdr[3] = 0;
    let calc_csum = crate::builders::carriers::internet_checksum(&hdr);
    let flowid = c_be_u32(payload, 4)?;
    let mut tokens = String::from("rfc1241encap");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "hdrlen", hdrlen, 8);
    push_if(&mut tokens, "mtype", mtype, 1);
    push_if(&mut tokens, "reason", reason, 0);
    if wire_csum != calc_csum && wire_csum != 0 {
        push_if(&mut tokens, "checksum", wire_csum, 0);
    }
    push_if(&mut tokens, "flowid", flowid, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(8..def.len()) == def.get(8..def.len()) {
            def.len()
        } else {
            8usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Rfc1241encap,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

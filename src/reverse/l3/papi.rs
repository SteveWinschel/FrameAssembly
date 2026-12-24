//! Aruba Process Application Programming Interface (PAPI) (`papi`) reverse decompiler.
//!
//! Standard: Aruba PAPI (UDP 8211).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `papi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_papi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 48 {
        return None;
    }
    let magic = c_be_u16(payload, 0)?;
    let ver = c_be_u16(payload, 2)?;
    let seqno = c_be_u32(payload, 4)?;
    let sip = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let dip = Ipv4Addr::new(
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
        *payload.get(15)?,
    );
    let sport = c_be_u16(payload, 16)?;
    let dport = c_be_u16(payload, 18)?;
    let flags = c_be_u16(payload, 20)?;
    let paylen = usize::from(c_be_u16(payload, 22)?);
    let mut tokens = String::from("papi");
    push_hex(&mut tokens, "magic", u64::from(magic), 0x4972, 4);
    push_if(&mut tokens, "version", ver, 0);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_ip_if(&mut tokens, "srcipval", sip, Ipv4Addr::UNSPECIFIED);
    push_ip_if(&mut tokens, "dstipval", dip, Ipv4Addr::UNSPECIFIED);
    push_if(&mut tokens, "srcportval", sport, 0);
    push_if(&mut tokens, "dstportval", dport, 0);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 4);
    let end = 48usize.checked_add(paylen)?.min(payload.len());
    if paylen > 0 {
        push_if(&mut tokens, "paylen", paylen as u16, 0);
        push_bytes_if(&mut tokens, "body", payload.get(48..end)?, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Papi,
        tokens,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

//! Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`) reverse decompiler.
//!
//! Standard: RFC 908 / RFC 1151 (IANA 27).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `rfc908rdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rfc908rdp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::rfc908rdp::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let b0 = *body.first()?;
    let flags = b0 & 0xFC;
    let version = b0 & 0x03;
    let hdrlen = *body.get(1)?;
    if !(1..=2).contains(&version) || hdrlen < 9 {
        return None;
    }
    let rdpsport = *body.get(2)?;
    let rdpdport = *body.get(3)?;
    let dlen = u16::from_be_bytes(body.get(4..6)?.try_into().ok()?);
    let seqnum = u32::from_be_bytes(body.get(6..10)?.try_into().ok()?);
    let rdpack = u32::from_be_bytes(body.get(10..14)?.try_into().ok()?);
    let checksum = u16::from_be_bytes(body.get(14..16)?.try_into().ok()?);

    let mut tokens = String::from("rfc908rdp");
    push_if(&mut tokens, "flags", flags, 0x80);
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "hdrlen", hdrlen, 9);
    push_if(&mut tokens, "rdpsport", rdpsport, 1);
    push_if(&mut tokens, "rdpdport", rdpdport, 2);
    push_if(&mut tokens, "dlen", dlen, 0);
    push_if(&mut tokens, "seqnum", seqnum, 0x0001_0000);
    push_if(&mut tokens, "rdpack", rdpack, 0);
    push_if(&mut tokens, "checksum", checksum, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Rfc908rdp,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

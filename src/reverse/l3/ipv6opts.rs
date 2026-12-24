//! IPv6 Destination Options Header (`ipv6opts`) reverse decompiler.
//!
//! Standard: RFC 8200 §4.6.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `ipv6opts` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipv6opts(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let opttype = *payload.get(2)?;
    if opttype == 0x8B {
        return None;
    }
    let nxthdr = *payload.first()?;
    let hdrextlen = *payload.get(1)?;
    let hdr_bytes = (usize::from(hdrextlen) + 1) * 8;
    if hdr_bytes > payload.len() {
        return None;
    }
    let optlen = *payload.get(3)?;
    let end = 4usize.checked_add(usize::from(optlen))?.min(hdr_bytes);
    let optdata = payload.get(4..end).unwrap_or(&[]);
    let mut tokens = String::from("ipv6opts");
    push_if(&mut tokens, "nxthdr", nxthdr, 59);
    push_if(&mut tokens, "hdrextlen", hdrextlen, 0);
    push_if(&mut tokens, "opttype", opttype, 1);
    push_if(&mut tokens, "optlen", optlen, 4);
    push_bytes_if(&mut tokens, "optdata", optdata, &[0u8; 4]);
    Some(ProtocolDissection {
        protocol: Protocol::Ipv6opts,
        tokens,
        residual_payload: payload.get(hdr_bytes..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

//! IPv6 Hop-by-Hop Options Header (`hopopt`) reverse decompiler.
//!
//! Standard: RFC 8200 §4.3 / RFC 2711.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `hopopt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hopopt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let nxthdr = *payload.first()?;
    let hdrextlen = *payload.get(1)?;
    let hdr_bytes = (usize::from(hdrextlen) + 1) * 8;
    if hdr_bytes > payload.len() {
        return None;
    }
    let opttype = *payload.get(2)?;
    let optlen = *payload.get(3)?;
    let mut tokens = String::from("hopopt");
    push_if(&mut tokens, "nxthdr", nxthdr, 59);
    push_if(&mut tokens, "hdrextlen", hdrextlen, 0);
    push_if(&mut tokens, "opttype", opttype, 5);
    push_if(&mut tokens, "optlen", optlen, 2);
    if opttype == 5 && optlen == 2 && payload.get(6..8) == Some(&[0x01, 0x00]) {
        let ralert = c_be_u16(payload, 4)?;
        push_if(&mut tokens, "ralert", ralert, 0);
    } else {
        let end = 4usize.checked_add(usize::from(optlen))?.min(hdr_bytes);
        let data = payload.get(4..end).unwrap_or(&[]);
        push_bytes_if(&mut tokens, "optdata", data, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Hopopt,
        tokens,
        residual_payload: payload.get(hdr_bytes..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

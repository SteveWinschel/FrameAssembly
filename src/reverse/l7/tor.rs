//! Tor Link/OR Cell Protocol (v4+) (`tor`) reverse decompiler.
//!
//! Standard: Tor Protocol Specification tor-spec.txt §3 (<https://spec.torproject.org/tor-spec/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default VERSIONS cell payload bytes (`linkver = 4`).
const DEFAULT_CELL: &[u8] = &[0x00, 0x04];

/// Attempts to dissect a `tor` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tor(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 || *payload.get(4)? != 7 {
        return None;
    }
    let circid = c_be_u32(payload, 0)?;
    let command = *payload.get(4)?;
    let paylen = usize::from(c_be_u16(payload, 5)?);
    let end = 7usize.checked_add(paylen)?;
    let cellbody = payload.get(7..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("tor");
    push_if(&mut tokens, "circid", circid, 0);
    push_if(&mut tokens, "command", command, 7);
    if cellbody.len() == 2 && command == 7 {
        let linkver = c_be_u16(cellbody, 0)?;
        push_if(&mut tokens, "linkver", linkver, 4);
    } else {
        push_bytes_if(&mut tokens, "cellbody", cellbody, DEFAULT_CELL);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Tor,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

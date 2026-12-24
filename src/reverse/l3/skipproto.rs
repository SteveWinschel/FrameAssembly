//! Simple Key-Management for IP (SKIP) (`skipproto`) reverse decompiler.
//!
//! Standard: RFC 2356 (IANA 57).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `skipproto` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_skipproto(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let version = (*payload.first()? >> 4) & 0x0F;
    let kijalg = *payload.get(1)?;
    let kpalg = *payload.get(2)?;
    let miralg = *payload.get(3)?;
    let nsid = *payload.get(4)?;
    let ndid = *payload.get(5)?;
    let nxthdr = *payload.get(7)?;
    let mkid = payload.get(8..).unwrap_or(&[]);
    let mut tokens = String::from("skipproto");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "kijalg", kijalg, 0);
    push_if(&mut tokens, "kpalg", kpalg, 1);
    push_if(&mut tokens, "miralg", miralg, 1);
    push_if(&mut tokens, "nsid", nsid, 1);
    push_if(&mut tokens, "ndid", ndid, 1);
    push_if(&mut tokens, "nxthdr", nxthdr, 59);
    push_bytes_if(&mut tokens, "mkid", mkid, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Skipproto,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}

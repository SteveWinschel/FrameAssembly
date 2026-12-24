//! Xpress Transport Protocol 4.0 (XTP) (`xtp`) reverse decompiler.
//!
//! Standard: XTP Forum Specification Rev 4.0 (IANA IP Proto 36).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u32, c_be_u64};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `xtp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 36 {
        return None;
    }
    let key = c_be_u64(payload, 0)?;
    let cmd = c_be_u32(payload, 8)?;
    let dlen = c_be_u32(payload, 12)?;
    let wire_csum = c_be_u32(payload, 16)?;
    let sort = c_be_u32(payload, 20)?;
    let sync = c_be_u32(payload, 24)?;
    let seqno = c_be_u64(payload, 28)?;
    let mut tokens = String::from("xtp");
    push_if(&mut tokens, "key", key, 1);
    push_hex(&mut tokens, "cmd", u64::from(cmd), 1, 8);
    push_if(&mut tokens, "dlen", dlen, 0);
    if let Some(raw) = payload.get(..36) {
        let mut copy = raw.to_vec();
        if let Some(c) = copy.get_mut(16..20) {
            c.copy_from_slice(&[0, 0, 0, 0]);
        }
        let expected = u32::from(crate::builders::carriers::internet_checksum(&copy));
        if wire_csum != expected {
            push_hex(
                &mut tokens,
                "checksum",
                u64::from(wire_csum),
                u64::from(expected),
                8,
            );
        }
    }
    push_if(&mut tokens, "sort", sort, 0);
    push_if(&mut tokens, "sync", sync, 1);
    push_if(&mut tokens, "seqno", seqno, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Xtp,
        tokens,
        residual_payload: payload.get(36..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

//! Tailscale Magicsock Disco Protocol (`tsdisco`) reverse decompiler.
//!
//! Standard: Tailscale Open-Source disco/disco.go (<https://github.com/tailscale/tailscale/blob/main/disco/disco.go>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Default Tailscale disco magic bytes (`TS\xf0\x9f\x92\xac`).
const DEFAULT_MAGIC: &[u8] = &[0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC];

/// Attempts to dissect a `tsdisco` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tsdisco(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 76 {
        return None;
    }
    let magic = payload.get(..6)?;
    let msgtype = *payload.get(62)?;
    let msgver = *payload.get(63)?;
    if magic != DEFAULT_MAGIC && (!matches!(msgtype, 1..=3) || msgver != 0) {
        return None;
    }
    let def = crate::builders::l7::tsdisco::DEFAULT_BODY;
    let senderkey = payload.get(6..38)?;
    let nonce = payload.get(38..62)?;
    let txid = payload.get(64..76)?;
    let body = payload.get(76..)?;

    let mut tokens = String::from("tsdisco");
    push_bytes_if(&mut tokens, "magic", magic, DEFAULT_MAGIC);
    push_bytes_if(&mut tokens, "senderkey", senderkey, def.get(6..38)?);
    push_bytes_if(&mut tokens, "nonce", nonce, def.get(38..62)?);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "msgver", msgver, 0);
    push_bytes_if(&mut tokens, "txid", txid, def.get(64..76)?);
    push_bytes_if(&mut tokens, "body", body, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tsdisco,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}

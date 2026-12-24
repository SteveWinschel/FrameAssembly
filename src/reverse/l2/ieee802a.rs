//! IEEE 802a OUI Extended EtherType (`ieee802a`) reverse decompiler.
//!
//! Standard: IEEE Std 802a-2003 / IEEE 802 OUI Extended EtherType.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `ieee802a` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ieee802a(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let oui = payload.get(0..3)?;
    let pid = c_be_u16(payload, 3)?;
    let rest = payload.get(5..)?;
    let mut tokens = String::from("ieee802a");
    push_bytes_if(&mut tokens, "oui", oui, &[0x00, 0x00, 0x5E]);
    push_hex(&mut tokens, "pid", u64::from(pid), 1, 4);
    let mut consumed = 46usize.min(payload.len());
    if rest.len() == 41 && rest.iter().all(|&b| b == 0xAA) {
        // Exact default fill.
    } else if rest.len() >= 7
        && rest.get(7..).is_some_and(|tail| {
            tail.iter()
                .all(|&b| b == tail.first().copied().unwrap_or(0xAA))
        })
    {
        let tag = c_be_u16(rest, 0)?;
        let seqno = c_be_u16(rest, 2)?;
        let flags = *rest.get(4)?;
        let version = *rest.get(5)?;
        let priority = *rest.get(6)?;
        let padbyte = rest.get(7).copied().unwrap_or(0xAA);
        if tag != 0 || seqno != 0 || flags != 0 || version != 0 || priority != 0 {
            push_if(&mut tokens, "tag", tag, 0);
            push_if(&mut tokens, "seqno", seqno, 0);
            push_if(&mut tokens, "flags", flags, 0);
            push_if(&mut tokens, "version", version, 0);
            push_if(&mut tokens, "priority", priority, 0);
            push_hex(&mut tokens, "padbyte", u64::from(padbyte), 0xAA, 2);
            push_if(&mut tokens, "bodylen", rest.len() as u16, 41);
            consumed = payload.len();
        } else {
            push_bytes_if(&mut tokens, "body", rest, &[]);
            consumed = payload.len();
        }
    } else if !rest.is_empty() {
        push_bytes_if(&mut tokens, "body", rest, &[]);
        consumed = payload.len();
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ieee802a,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

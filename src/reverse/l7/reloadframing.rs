//! RELOAD Framing Protocol (RFC 6940) (`reloadframing`) reverse decompiler.
//!
//! Standard: RFC 6940 Section 5.6 (RELOAD Framing, IANA TCP/UDP 6084).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `reloadframing` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_reloadframing(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let frametype = *payload.first()?;
    if !matches!(frametype, 128 | 129) {
        return None;
    }
    let frameseq = c_be_u32(payload, 1)?;
    let mut tokens = String::from("reloadframing");
    push_if(&mut tokens, "frametype", frametype, 129);
    push_if(&mut tokens, "frameseq", frameseq, 1);

    let consumed: usize = if frametype == 129 {
        let received = c_be_u32(payload, 5)?;
        push_if(&mut tokens, "received", received, 0);
        9
    } else {
        let len_s = payload.get(5..8)?;
        let dlen = usize::try_from(u32::from_be_bytes([0, len_s[0], len_s[1], len_s[2]])).ok()?;
        let end = 8usize.checked_add(dlen)?;
        let msg = payload.get(8..end)?;
        if msg.len() >= 16 {
            let token = c_be_u32(msg, 0)?;
            let overlay = c_be_u32(msg, 4)?;
            let configseq = c_be_u16(msg, 8)?;
            let hopttl = *msg.get(10)?;
            let fragflags = c_be_u32(msg, 12)?;
            let bodyhex = msg.get(16..)?;
            push_if(&mut tokens, "token", token, 3_527_756_879);
            push_if(&mut tokens, "overlay", overlay, 0);
            push_if(&mut tokens, "configseq", configseq, 0);
            push_if(&mut tokens, "hopttl", hopttl, 0);
            push_if(&mut tokens, "fragflags", fragflags, 0);
            if !bodyhex.is_empty() && bodyhex.iter().all(|&b| b == 0) {
                push_if(&mut tokens, "datalen", dlen as u32, 0);
            } else {
                push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[]);
            }
        } else {
            push_bytes_if(&mut tokens, "bodyhex", msg, &[]);
        }
        end
    };

    Some(ProtocolDissection {
        protocol: Protocol::Reloadframing,
        tokens,
        residual_payload: payload.get(consumed..)?.to_vec(),
        explicit_transport: None,
    })
}

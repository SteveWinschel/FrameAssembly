//! RSVP-E2E-IGNORE Aggregation Header (`rsvpe2ei`) reverse decompiler.
//!
//! Standard: RFC 3175 §4 (IANA 134).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `rsvpe2ei` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rsvpe2ei(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    let flags = b0 & 0x0F;
    let msgtype = *payload.get(1)?;
    let wire_csum = c_be_u16(payload, 2)?;
    let mut tmp = payload.to_vec();
    tmp[2] = 0;
    tmp[3] = 0;
    let calc_csum = crate::builders::carriers::internet_checksum(&tmp);
    let sendttl = *payload.get(4)?;
    let reserved = *payload.get(5)?;
    let msglen = c_be_u16(payload, 6)?;
    let mut tokens = String::from("rsvpe2ei");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    if wire_csum != calc_csum && wire_csum != 0 {
        push_if(&mut tokens, "checksum", wire_csum, 0);
    }
    push_if(&mut tokens, "sendttl", sendttl, 64);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_if(&mut tokens, "msglen", msglen, 8);
    Some(ProtocolDissection {
        protocol: Protocol::Rsvpe2ei,
        tokens,
        residual_payload: payload.get(8..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

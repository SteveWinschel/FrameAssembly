//! Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) (`xti`) reverse decompiler.
//!
//! Standard: Deutsche Börse T7 Enhanced Cash Trading Interface 10.0 (XTI).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `xti` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xti(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let body_len = usize::try_from(c_le_u32(payload, 0)?).ok()?;
    let templateid = c_le_u16(payload, 4)?;
    if body_len < 16 || body_len > payload.len() || !(10000..=10999).contains(&templateid) {
        return None;
    }
    let networkmsgid = payload.get(6..14)?;

    let mut tokens = String::from("xti");
    push_if(&mut tokens, "templateid", templateid, 10011);
    if body_len != 16 && body_len != 56 {
        push_if(&mut tokens, "bodylen", body_len as u32, 16);
    }
    push_bytes_if(&mut tokens, "networkmsgid", networkmsgid, &[0u8; 8]);

    if body_len >= 56 {
        let msgseqnum = c_le_u32(payload, 16)?;
        let sessionid = c_le_u32(payload, 20)?;
        let applsubid = c_le_u32(payload, 24)?;
        let partitionid = c_le_u16(payload, 28)?;
        let applid = *payload.get(30)?;
        let heartbtint = c_le_u32(payload, 32)?;
        let sendercompid = c_le_u32(payload, 36)?;
        let clordid = c_le_u64(payload, 40)?;
        let securityid = c_le_u64(payload, 48)? as i64;
        push_if(&mut tokens, "msgseqnum", msgseqnum, 0);
        push_if(&mut tokens, "sessionid", sessionid, 0);
        push_if(&mut tokens, "applsubid", applsubid, 0);
        push_if(&mut tokens, "partitionid", partitionid, 0);
        push_if(&mut tokens, "applid", applid, 0);
        push_if(&mut tokens, "heartbtint", heartbtint, 30000);
        push_if(&mut tokens, "sendercompid", sendercompid, 0);
        push_if(&mut tokens, "clordid", clordid, 0);
        push_if(&mut tokens, "securityid", securityid, 0);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Xti,
        tokens,
        residual_payload: payload.get(body_len..)?.to_vec(),
        explicit_transport: None,
    })
}

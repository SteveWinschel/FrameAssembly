//! YAMI4 Messaging Protocol (`yami`) reverse decompiler.
//!
//! Standard: YAMI4 Core Messaging Specification (inspirel.com/yami4).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 8-byte zero YAMI4 frame header+payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Attempts to dissect a `yami` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_yami(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let msgid = c_le_u32(payload, 0)?;
    let framenum = c_le_u32(payload, 4)?;
    let hdrsize = c_le_u32(payload, 8)?;
    let paylen = c_le_u32(payload, 12)?;
    let data = payload.get(16..)?;
    let default_paylen = u32::try_from(
        data.len()
            .saturating_sub(usize::try_from(hdrsize).unwrap_or(0)),
    )
    .unwrap_or(u32::MAX);

    let mut tokens = String::from("yami");
    push_if(&mut tokens, "msgid", msgid, 1);
    push_if(&mut tokens, "framenum", framenum, 0);
    push_if(&mut tokens, "hdrsize", hdrsize, 4);
    push_if(&mut tokens, "paylen", paylen, default_paylen);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Yami,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}

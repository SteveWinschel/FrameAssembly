//! IEEE 1722.1 AVDECC Discovery (ADP) (`avdeccadp`) reverse decompiler.
//!
//! Standard: IEEE 1722.1-2013 §6.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Default AVDECC Entity ID matching `DEFAULT_BODY`.
const DEF_ENTITY_ID: u64 = 0x0011_22FF_FE33_4455;

/// Attempts to dissect a `avdeccadp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_avdeccadp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 68 || *payload.first()? != 0xFA {
        return None;
    }
    let msgtype = *payload.get(1)? & 0x0F;
    let vt_len = c_be_u16(payload, 2)?;
    if (vt_len & 0x07FF) != 56 {
        return None;
    }
    let validtime = u8::try_from(vt_len >> 11).ok()?;
    let entityid = c_be_u64(payload, 4)?;
    let modelid = c_be_u64(payload, 12)?;
    let entitycaps = c_be_u32(payload, 20)?;
    let mut tokens = String::from("avdeccadp");
    push_if(&mut tokens, "msgtype", msgtype, 2);
    push_if(&mut tokens, "validtime", validtime, 10);
    push_if(&mut tokens, "entityid", entityid, DEF_ENTITY_ID);
    push_if(&mut tokens, "modelid", modelid, 0);
    push_if(&mut tokens, "entitycaps", entitycaps, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Avdeccadp,
        tokens,
        residual_payload: payload.get(68..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

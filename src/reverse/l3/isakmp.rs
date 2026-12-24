//! ISAKMP / IKEv1 (`isakmp`) reverse decompiler.
//!
//! Standard: RFC 2408 (ISAKMP) / RFC 2409 (IKEv1).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `isakmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_isakmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let ver = *payload.get(17)?;
    let majorver = (ver >> 4) & 0x0F;
    if majorver != 1 {
        return None;
    }
    let minorver = ver & 0x0F;
    let ispi = payload.get(0..8)?;
    let rspi = payload.get(8..16)?;
    let nextpayload = *payload.get(16)?;
    let exchangetype = *payload.get(18)?;
    let flags = *payload.get(19)?;
    let msgid = c_be_u32(payload, 20)?;
    let length = usize::try_from(c_be_u32(payload, 24)?).ok()?;
    if length < 28 || length > payload.len() {
        return None;
    }
    let mut tokens = String::from("isakmp");
    push_bytes_if(&mut tokens, "ispi", ispi, &[1, 2, 3, 4, 5, 6, 7, 8]);
    push_bytes_if(&mut tokens, "rspi", rspi, &[0u8; 8]);
    push_if(&mut tokens, "nextpayload", nextpayload, 0);
    push_if(&mut tokens, "minorver", minorver, 0);
    push_if(&mut tokens, "exchangetype", exchangetype, 2);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "msgid", msgid, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Isakmp,
        tokens,
        residual_payload: payload.get(28..length).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

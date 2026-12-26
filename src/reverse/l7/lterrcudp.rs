//! 3GPP LTE RRC over UDP (`lterrcudp`) reverse decompiler.
//!
//! Standard: 3GPP TS 36.331 (E-UTRA RRC Unaligned PER over UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `lterrcudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lterrcudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 || *payload.get(1)? != 0 {
        return None;
    }
    let channel = *payload.first()?;
    if channel > 6 {
        return None;
    }
    let uper_len = usize::from(c_be_u16(payload, 2)?);
    let end = 4usize.checked_add(uper_len)?;
    if end > payload.len() {
        return None;
    }
    let mut out = String::from("lterrcudp");
    push_if(&mut out, "channel", channel, 0);
    push_bytes_if(&mut out, "uperbytes", payload.get(4..end)?, &[]);
    Some(sd(
        Protocol::Lterrcudp,
        out,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}

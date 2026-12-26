//! Armagetron Advanced Game Protocol (`armagetronad`) reverse decompiler.
//!
//! Standard: Armagetron Advanced Network Protocol (UDP 4533-4534).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `armagetronad` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_armagetronad(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let descid = c_be_u16(payload, 0)?;
    let msgid = c_be_u16(payload, 2)?;
    let datalen = c_be_u16(payload, 4)?;
    let data_bytes = usize::from(datalen).checked_mul(2)?;
    let data_end = 6usize.checked_add(data_bytes)?;
    let sender_end = data_end.checked_add(2)?;
    let data = payload.get(6..data_end)?;
    let senderid = c_be_u16(payload, data_end)?;

    let mut t = String::from("armagetronad");
    push_if(&mut t, "descid", descid, 1);
    push_if(&mut t, "msgid", msgid, 0);
    push_bytes_if(&mut t, "data", data, &[]);
    push_if(&mut t, "senderid", senderid, 0);
    Some(sd(
        Protocol::Armagetronad,
        t,
        payload.get(sender_end..).unwrap_or(&[]).to_vec(),
    ))
}

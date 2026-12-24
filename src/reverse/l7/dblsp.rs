//! Dropbox LAN Sync Protocol (`dblsp`) reverse decompiler.
//!
//! Standard: Dropbox LAN Sync Protocol v1 (TCP 17500).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `dblsp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dblsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 || payload.get(3) != Some(&0x00) {
        return None;
    }
    let msgtype = *payload.first()?;
    let major = *payload.get(1)?;
    let minor = *payload.get(2)?;
    let reclen = usize::from(c_be_u16(payload, 4)?);
    let end = 6usize.checked_add(reclen)?;
    let body = payload.get(6..end)?;

    let mut tokens = String::from("dblsp");
    push_if(&mut tokens, "msgtype", msgtype, 22);
    let magic = (u16::from(major) << 8) | u16::from(minor);
    if magic != 0x0300 {
        push_if(&mut tokens, "major", major, 3);
        push_if(&mut tokens, "minor", minor, 0);
    }
    if body != [0u8; 16] {
        if body.is_empty() {
            tokens.push_str(" bodyhex \"\"");
        } else if body.iter().all(|&b| b == 0) {
            push_if(&mut tokens, "reclen", reclen as u16, 16);
        } else {
            push_bytes_if(&mut tokens, "bodyhex", body, &[0u8; 16]);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Dblsp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}

//! SAP Diag Protocol (SAP GUI) (`sapdiag`) reverse decompiler.
//!
//! Standard: SAP Diag / Dispatcher Protocol (SAP NetWeaver).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `sapdiag` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sapdiag(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let ni_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(ni_len)?;
    let body = payload.get(4..end)?;
    if body.len() < 8
        || body.starts_with(b"NI_PING")
        || body.starts_with(b"NI_PONG")
        || body.starts_with(b"NI_ROUTE\0")
        || body.starts_with(b"NI_RTERR\0")
        || body.starts_with(b"NI_RAW\0")
    {
        return None;
    }

    let (dpheader, diag_off) = if body.len() >= 208 && body.get(..200)?.iter().all(|&b| b == 0) {
        (true, 200usize)
    } else {
        (false, 0usize)
    };
    let hdr = body.get(diag_off..diag_off.checked_add(8)?)?;
    let mode = *hdr.first()?;
    let comflag = *hdr.get(1)?;
    let modestat = *hdr.get(2)?;
    let errno = *hdr.get(3)?;
    let msgtype = *hdr.get(4)?;
    let msginfo = *hdr.get(5)?;
    let msgrc = *hdr.get(6)?;
    let compress = *hdr.get(7)?;
    let mut rest = body.get(diag_off + 8..)?;
    let mut stepid = 0u8;
    if rest.first() == Some(&0x10) && rest.len() >= 2 {
        stepid = *rest.get(1)?;
        rest = rest.get(2..)?;
    }

    let mut tokens = String::from("sapdiag");
    push_if(&mut tokens, "mode", mode, 1);
    push_if(&mut tokens, "comflag", comflag, 0);
    push_if(&mut tokens, "modestat", modestat, 0);
    push_if(&mut tokens, "errno", errno, 0);
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "msginfo", msginfo, 0);
    push_if(&mut tokens, "msgrc", msgrc, 0);
    push_if(&mut tokens, "compress", compress, 0);
    push_bool_if(&mut tokens, "dpheader", dpheader, false);
    push_if(&mut tokens, "stepid", stepid, 0);
    let expected_min = diag_off + 8 + if stepid != 0 { 2 } else { 0 };
    if rest.is_empty() && ni_len > expected_min {
        push_if(&mut tokens, "nilength", ni_len as u32, 8);
    } else if !rest.is_empty() {
        push_bytes_if(&mut tokens, "usercmd", rest, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Sapdiag,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}

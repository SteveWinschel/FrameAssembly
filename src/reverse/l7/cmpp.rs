//! China Mobile Point-to-Point SMS Protocol (CMPP) (`cmpp`) reverse decompiler.
//!
//! Standard: China Mobile CMPP v2.0/v3.0 (TCP 7890).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{push_hex, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `cmpp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cmpp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let totallen = c_be_u32(payload, 0)? as usize;
    if totallen < 12 || payload.len() < totallen {
        return None;
    }
    let cmdid = c_be_u32(payload, 4)?;
    let seqid = c_be_u32(payload, 8)?;
    let mut tokens = String::from("cmpp");
    push_hex(&mut tokens, "commandid", u64::from(cmdid), 8, 8);
    push_if(&mut tokens, "seqid", seqid, 1);
    if cmdid == 1 && totallen >= 39 {
        let sa = payload.get(12..18)?;
        let sa_trim = sa.split(|&b| b == 0).next().unwrap_or(&[]);
        if let Ok(s) = core::str::from_utf8(sa_trim) {
            push_str_if(&mut tokens, "srcaddr", s, "");
        }
        push_hex(
            &mut tokens,
            "version",
            u64::from(*payload.get(34)?),
            0x20,
            2,
        );
    } else if (cmdid == 4 || cmdid == 5) && totallen >= 29 {
        let sid = payload
            .get(12..22)?
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[]);
        if let Ok(s) = core::str::from_utf8(sid) {
            push_str_if(&mut tokens, "serviceid", s, "");
        }
        let sa = payload
            .get(22..28)?
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[]);
        if let Ok(s) = core::str::from_utf8(sa) {
            push_str_if(&mut tokens, "srcaddr", s, "");
        }
        let clen = usize::from(*payload.get(28)?);
        if 29 + clen <= totallen
            && let Ok(s) = core::str::from_utf8(payload.get(29..29 + clen)?)
        {
            push_str_if(&mut tokens, "content", s, "");
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Cmpp,
        tokens,
        residual_payload: payload.get(totallen..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

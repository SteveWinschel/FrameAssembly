//! ESnet iPerf3 (`iperf3`) reverse decompiler.
//!
//! Standard: ESnet iPerf3 Protocol.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `iperf3` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iperf3(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    let mut tokens = String::from("iperf3");
    let mut pos = if payload.len() >= 37 && payload.get(36) == Some(&0) {
        let raw = payload.get(..36)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(36);
        let cookie = core::str::from_utf8(raw.get(..end)?).ok()?;
        push_str_if(
            &mut tokens,
            "cookie",
            cookie,
            "012345678901234567890123456789012345",
        );
        37usize
    } else {
        let st = *payload.first()?;
        if !(1..=16).contains(&st) {
            return None;
        }
        match st {
            1 => push_flag_if(&mut tokens, "teststart", true),
            2 => push_flag_if(&mut tokens, "testrunning", true),
            4 => push_flag_if(&mut tokens, "testend", true),
            9 => push_flag_if(&mut tokens, "paramexchg", true),
            10 => push_flag_if(&mut tokens, "createstrm", true),
            13 => push_flag_if(&mut tokens, "exchgresults", true),
            14 => push_flag_if(&mut tokens, "displayres", true),
            16 => push_flag_if(&mut tokens, "iperfdone", true),
            other => push_if(&mut tokens, "state", other, 0),
        }
        1usize
    };
    if pos + 4 <= payload.len()
        && let Some(jlen) = c_be_u32(payload, pos).and_then(|v| usize::try_from(v).ok())
        && jlen > 0
        && pos + 4 + jlen <= payload.len()
        && let Ok(jp) = core::str::from_utf8(payload.get(pos + 4..pos + 4 + jlen)?)
    {
        push_str_if(&mut tokens, "jsonparams", jp, "");
        pos += 4 + jlen;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Iperf3,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}

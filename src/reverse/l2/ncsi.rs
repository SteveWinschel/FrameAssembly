//! DMTF NC-SI (Network Controller Sideband Interface) (`ncsi`) reverse decompiler.
//!
//! Standard: DMTF DSP0222 v1.2.0.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `ncsi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ncsi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let mcid = *payload.first()?;
    let hdrrev = *payload.get(1)?;
    let inst = *payload.get(3)?;
    let cmdtype = *payload.get(4)?;
    let pkg_ch = *payload.get(5)?;
    let pkgid = (pkg_ch >> 5) & 0x07;
    let chid = pkg_ch & 0x1F;
    let paylen = c_be_u16(payload, 6)? & 0x0FFF;
    let is_resp = payload.len() >= 24
        && ((cmdtype & 0x80) != 0
            || (payload.len() == 24 && payload.get(20..24) == Some(&[0, 0, 0, 0])));
    let (respcode, reasoncode, checksum, consumed) = if is_resp {
        (
            c_be_u16(payload, 16)?,
            c_be_u16(payload, 18)?,
            c_be_u32(payload, 20)?,
            24usize,
        )
    } else {
        (0u16, 0u16, c_be_u32(payload, 16)?, 20usize)
    };
    let mut tokens = String::from("ncsi");
    push_if(&mut tokens, "mcid", mcid, 0);
    push_if(&mut tokens, "hdrrev", hdrrev, 1);
    push_if(&mut tokens, "instanceid", inst, 1);
    push_hex(&mut tokens, "cmdtype", u64::from(cmdtype), 0, 2);
    push_if(&mut tokens, "pkgid", pkgid, 0);
    push_if(&mut tokens, "channelid", chid, 0);
    push_if(&mut tokens, "paylen", paylen, 0);
    push_if(&mut tokens, "respcode", respcode, 0);
    push_if(&mut tokens, "reasoncode", reasoncode, 0);
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 8);
    Some(ProtocolDissection {
        protocol: Protocol::Ncsi,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

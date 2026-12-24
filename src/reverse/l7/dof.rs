//! OpenDOF Protocol Stack (`dof`) reverse decompiler.
//!
//! Standard: OpenDOF / Panasonic DOF Network Protocol (UDP 3567/5567).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::dof::DEFAULT_PADDING;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `dof` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dof(payload: &[u8]) -> Option<ProtocolDissection> {
    let first = *payload.first()?;
    let flagpresent = (first & 0x80) != 0;
    let dnpversion = first & 0x7f;
    if dnpversion > 2 {
        return None;
    }

    let mut tokens = String::from("dof");
    push_bool_if(&mut tokens, "flagpresent", flagpresent, true);

    if dnpversion >= 1 && payload.len() >= 18 {
        let dnpflags = *payload.get(1)?;
        let dnpseq = c_be_u32(payload, 2)?;
        let srcdnpport = c_be_u32(payload, 6)?;
        let dstdnpport = c_be_u32(payload, 10)?;
        let dppversion = *payload.get(14)?;
        let appid = c_be_u16(payload, 15)?;
        let opcode = *payload.get(17)?;
        push_if(&mut tokens, "dnpversion", dnpversion, 0);
        push_hex(&mut tokens, "dnpflags", u64::from(dnpflags), 0, 2);
        push_if(&mut tokens, "dnpseq", dnpseq, 0);
        push_if(&mut tokens, "srcdnpport", srcdnpport, 0);
        push_if(&mut tokens, "dstdnpport", dstdnpport, 0);
        push_if(&mut tokens, "dppversion", dppversion, 2);
        push_if(&mut tokens, "appid", appid, 0);
        push_if(&mut tokens, "opcode", opcode, 0);
        let residual = payload.get(18..).unwrap_or(&[]).to_vec();
        Some(sd(Protocol::Dof, tokens, residual))
    } else {
        push_if(&mut tokens, "dnpversion", dnpversion, 0);
        let pad = payload.get(1..).unwrap_or(&[]);
        push_bytes_if(&mut tokens, "padding", pad, DEFAULT_PADDING);
        Some(sd(Protocol::Dof, tokens, alloc::vec::Vec::new()))
    }
}

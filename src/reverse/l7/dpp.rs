//! Wi-Fi Device Provisioning Protocol (`dpp`) reverse decompiler.
//!
//! Standard: Wi-Fi Alliance Easy Connect / DPP TCP (port 7871).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `dpp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dpp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let pdu_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let total_len = 4usize.checked_add(pdu_len)?;
    if pdu_len < 1 || total_len > payload.len() {
        return None;
    }
    let pdu = payload.get(4..total_len)?;
    let actiontype = *pdu.first()?;

    let mut tokens = String::from("dpp");
    push_if(&mut tokens, "actiontype", actiontype, 0);

    if pdu.len() >= 11 {
        let status = *pdu.get(1)?;
        let transid = *pdu.get(2)?;
        let protocolver = *pdu.get(3)?;
        let capabilities = *pdu.get(4)?;
        let opclass = *pdu.get(5)?;
        let channel = *pdu.get(6)?;
        let group = c_be_u16(pdu, 7)?;
        let cid_len = usize::from(c_be_u16(pdu, 9)?);
        let cid_end = 11usize.checked_add(cid_len)?;
        if cid_end > pdu.len() {
            return None;
        }
        let codeid = core::str::from_utf8(pdu.get(11..cid_end)?).ok()?;
        let attrs = pdu.get(cid_end..)?;
        push_if(&mut tokens, "status", status, 0);
        push_if(&mut tokens, "transid", transid, 0);
        push_if(&mut tokens, "protocolver", protocolver, 2);
        push_hex(&mut tokens, "capabilities", u64::from(capabilities), 0, 2);
        push_if(&mut tokens, "opclass", opclass, 0);
        push_if(&mut tokens, "channel", channel, 0);
        push_if(&mut tokens, "group", group, 19);
        push_str_if(&mut tokens, "codeid", codeid, "");
        push_bytes_if(&mut tokens, "attrs", attrs, &[]);
    }

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Dpp, tokens, residual))
}

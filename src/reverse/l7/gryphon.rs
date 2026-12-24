//! Dearborn Group Gryphon Protocol (`gryphon`) reverse decompiler.
//!
//! Standard: DG Technologies Gryphon Communication Protocol (TCP 7000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::gryphon::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `gryphon` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gryphon(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let data_len = usize::from(c_be_u16(payload, 4)?);
    let total_len = 8usize.checked_add(data_len)?;
    let frametype = *payload.get(6)?;
    if !(1..=4).contains(&frametype) || data_len < 2 || total_len > payload.len() {
        return None;
    }

    let srcunit = *payload.first()?;
    let srcchan = *payload.get(1)?;
    let dstunit = *payload.get(2)?;
    let dstchan = *payload.get(3)?;
    let reserved = *payload.get(7)?;
    let command = *payload.get(8)?;

    let mut tokens = String::from("gryphon");
    push_if(&mut tokens, "srcunit", srcunit, 1);
    push_if(&mut tokens, "srcchan", srcchan, 0);
    push_if(&mut tokens, "dstunit", dstunit, 2);
    push_if(&mut tokens, "dstchan", dstchan, 0);
    push_if(&mut tokens, "frametype", frametype, 1);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_if(&mut tokens, "command", command, 1);

    let extra = match frametype {
        2 if data_len >= 6 => {
            let context = *payload.get(9)?;
            let status = c_be_u32(payload, 10)?;
            push_if(&mut tokens, "context", context, 0);
            push_if(&mut tokens, "status", status, 0);
            payload.get(14..total_len)?
        }
        4 => {
            let priority = *payload.get(9)?;
            push_if(&mut tokens, "priority", priority, 0);
            payload.get(10..total_len)?
        }
        _ => {
            let context = *payload.get(9)?;
            push_if(&mut tokens, "context", context, 0);
            payload.get(10..total_len)?
        }
    };
    push_bytes_if(&mut tokens, "body", extra, DEFAULT_DATA);

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Gryphon, tokens, residual))
}

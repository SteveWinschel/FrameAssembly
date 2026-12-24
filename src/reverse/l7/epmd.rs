//! Erlang Port Mapper Daemon (`epmd`) reverse decompiler.
//!
//! Standard: Erlang/OTP EPMD Distribution Protocol (TCP 4369).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Parses the EPMD node registration tail (`portno`..`edata`) into `tokens`.
fn parse_node_info<'a>(tokens: &mut String, data: &'a [u8], pos: usize) -> Option<&'a [u8]> {
    let portno = c_be_u16(data, pos)?;
    let nodetype = *data.get(pos + 2)?;
    let protocol = *data.get(pos + 3)?;
    let disthigh = c_be_u16(data, pos + 4)?;
    let distlow = c_be_u16(data, pos + 6)?;
    let nlen = usize::from(c_be_u16(data, pos + 8)?);
    let nstart = pos.checked_add(10)?;
    let nend = nstart.checked_add(nlen)?;
    let nodename = core::str::from_utf8(data.get(nstart..nend)?).ok()?;
    let elen = usize::from(c_be_u16(data, nend)?);
    let estart = nend.checked_add(2)?;
    let eend = estart.checked_add(elen)?;
    let edata = data.get(estart..eend)?;

    push_if(tokens, "portno", portno, 0);
    push_if(tokens, "nodetype", nodetype, 77);
    push_if(tokens, "protocol", protocol, 0);
    push_if(tokens, "disthigh", disthigh, 5);
    push_if(tokens, "distlow", distlow, 5);
    push_str_if(tokens, "nodename", nodename, "");
    push_bytes_if(tokens, "edata", edata, &[]);
    Some(edata)
}

/// Attempts to dissect an `epmd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_epmd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let msg_len = usize::from(c_be_u16(payload, 0)?);
    let total_len = 2usize.checked_add(msg_len)?;
    if msg_len < 1 || total_len > payload.len() {
        return None;
    }
    let msg = payload.get(2..total_len)?;
    let msgtype = *msg.first()?;
    if !matches!(msgtype, 100 | 107 | 110 | 111 | 115 | 119 | 120 | 121 | 122) {
        return None;
    }

    let mut tokens = String::from("epmd");
    push_if(&mut tokens, "msgtype", msgtype, 110);

    match msgtype {
        110 => {}
        120 => {
            parse_node_info(&mut tokens, msg, 1)?;
        }
        121 if msg.len() >= 4 => {
            let result = *msg.get(1)?;
            let creation = c_be_u16(msg, 2)?;
            push_if(&mut tokens, "result", result, 0);
            push_if(&mut tokens, "creation", creation, 1);
        }
        122 => {
            let name = core::str::from_utf8(msg.get(1..)?).ok()?;
            push_str_if(&mut tokens, "nodename", name, "");
        }
        111 | 119 if msg.len() >= 2 => {
            let result = *msg.get(1)?;
            push_if(&mut tokens, "result", result, 0);
            if result == 0 && msg.len() >= 14 {
                parse_node_info(&mut tokens, msg, 2)?;
            }
        }
        _ => {
            if msg.len() > 1
                && let Ok(name) = core::str::from_utf8(msg.get(1..)?)
            {
                push_str_if(&mut tokens, "nodename", name, "");
            }
        }
    }

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Epmd, tokens, residual))
}

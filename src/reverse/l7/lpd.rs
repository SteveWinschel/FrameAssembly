//! Line Printer Daemon Protocol (LPD/LPR) (`lpd`) reverse decompiler.
//!
//! Standard: RFC 1179 (Line Printer Daemon Protocol, IANA TCP 515).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `lpd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lpd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let cmd = *payload.first()?;
    if !(1..=5).contains(&cmd) {
        return None;
    }
    let lf = payload.get(1..)?.iter().position(|&b| b == b'\n')?;
    let line = core::str::from_utf8(payload.get(1..1 + lf)?).ok()?;
    let mut parts = line.split(' ');
    let queue = parts.next()?;
    let mut agent = "";
    let mut jobnum = 0u32;
    if let Some(p1) = parts.next() {
        if let Ok(n) = p1.parse::<u32>() {
            jobnum = n;
        } else {
            agent = p1;
            if let Some(p2) = parts.next() {
                jobnum = p2.parse::<u32>().ok()?;
            }
        }
    }

    let mut pos = 2usize.checked_add(lf)?;
    let mut subcmd = 0u8;
    let mut count = 0u64;
    let mut filename = "";
    let mut ctrlhost = "";
    let mut ctrluser = "";
    let mut ctrltitle = "";

    if let Some(&b) = payload.get(pos)
        && b <= 3
        && let Some(sub_lf) = payload.get(pos + 1..)?.iter().position(|&c| c == b'\n')
    {
        let sub_line = core::str::from_utf8(payload.get(pos + 1..pos + 1 + sub_lf)?).ok()?;
        if let Some((cnt_s, fname)) = sub_line.split_once(' ') {
            subcmd = b;
            count = cnt_s.parse::<u64>().ok()?;
            filename = fname;
            pos = pos.checked_add(sub_lf + 2)?;
        }
    }

    while let Some(&prefix) = payload.get(pos) {
        if !matches!(prefix, b'H' | b'P' | b'T') {
            break;
        }
        let Some(cl_lf) = payload.get(pos + 1..)?.iter().position(|&c| c == b'\n') else {
            break;
        };
        let val = core::str::from_utf8(payload.get(pos + 1..pos + 1 + cl_lf)?).ok()?;
        match prefix {
            b'H' => ctrlhost = val,
            b'P' => ctrluser = val,
            b'T' => ctrltitle = val,
            _ => {}
        }
        pos = pos.checked_add(cl_lf + 2)?;
    }

    let mut tokens = String::from("lpd");
    push_if(&mut tokens, "cmd", cmd, 2);
    push_str_if(&mut tokens, "queue", queue, "lp");
    push_if(&mut tokens, "subcmd", subcmd, 0);
    push_if(&mut tokens, "count", count, 0);
    push_str_if(&mut tokens, "filename", filename, "");
    push_str_if(&mut tokens, "agent", agent, "");
    push_if(&mut tokens, "jobnum", jobnum, 0);
    push_str_if(&mut tokens, "ctrlhost", ctrlhost, "");
    push_str_if(&mut tokens, "ctrluser", ctrluser, "");
    push_str_if(&mut tokens, "ctrltitle", ctrltitle, "");

    Some(ProtocolDissection {
        protocol: Protocol::Lpd,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}

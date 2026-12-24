//! Beanstalkd Work Queue Protocol (`beanstalkd`) reverse decompiler.
//!
//! Standard: Beanstalkd Protocol Spec (<https://raw.githubusercontent.com/beanstalkd/beanstalkd/master/doc/protocol.txt>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `beanstalkd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_beanstalkd(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = find_subslice(payload, b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let parts: Vec<&str> = line.split(' ').collect();
    let mut pos = crlf + 2;
    let mut t = String::from("beanstalkd");
    match parts.first().copied()? {
        "put" if parts.len() == 5 => {
            let pri = parts[1].parse::<u32>().ok()?;
            let delay = parts[2].parse::<u32>().ok()?;
            let ttr = parts[3].parse::<u32>().ok()?;
            let blen = parts[4].parse::<usize>().ok()?;
            let body = core::str::from_utf8(payload.get(pos..pos.checked_add(blen)?)?).ok()?;
            pos = pos.checked_add(blen)?;
            if payload.get(pos..pos + 2) == Some(b"\r\n") {
                pos += 2;
            }
            push_if(&mut t, "priority", pri, 0);
            push_if(&mut t, "delay", delay, 0);
            push_if(&mut t, "ttr", ttr, 60);
            push_str_if(&mut t, "body", body, "hello");
        }
        cmd @ ("use" | "watch" | "ignore") if parts.len() == 2 => {
            push_str_if(&mut t, "command", cmd, "put");
            push_str_if(&mut t, "tube", parts[1], "default");
        }
        cmd @ ("delete" | "bury" | "touch" | "peek") if parts.len() == 2 => {
            push_str_if(&mut t, "command", cmd, "put");
            push_if(&mut t, "jobid", parts[1].parse::<u64>().ok()?, 1);
        }
        "release" if parts.len() == 4 => {
            push_str_if(&mut t, "command", "release", "put");
            push_if(&mut t, "jobid", parts[1].parse::<u64>().ok()?, 1);
            push_if(&mut t, "priority", parts[2].parse::<u32>().ok()?, 0);
            push_if(&mut t, "delay", parts[3].parse::<u32>().ok()?, 0);
        }
        cmd @ ("reserve" | "stats" | "quit") if parts.len() == 1 => {
            push_str_if(&mut t, "command", cmd, "put");
        }
        "INSERTED" if parts.len() == 2 => {
            push_str_if(&mut t, "status", "INSERTED", "");
            push_if(&mut t, "jobid", parts[1].parse::<u64>().ok()?, 1);
        }
        st @ ("RESERVED" | "OK") if parts.len() == 3 => {
            let jobid = parts[1].parse::<u64>().ok()?;
            let blen = parts[2].parse::<usize>().ok()?;
            let body = core::str::from_utf8(payload.get(pos..pos.checked_add(blen)?)?).ok()?;
            pos = pos.checked_add(blen)?;
            if payload.get(pos..pos + 2) == Some(b"\r\n") {
                pos += 2;
            }
            push_str_if(&mut t, "status", st, "");
            push_if(&mut t, "jobid", jobid, 1);
            push_str_if(&mut t, "body", body, "hello");
        }
        st @ ("DELETED" | "NOT_FOUND" | "TIMED_OUT") if parts.len() == 1 => {
            push_str_if(&mut t, "status", st, "");
        }
        _ => return None,
    }
    Some(sd(
        Protocol::Beanstalkd,
        t,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}

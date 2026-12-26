//! Apache JServ Protocol v1.3 (`ajp13`) reverse decompiler.
//!
//! Standard: Apache Tomcat AJP/1.3 Wire Protocol (TCP 8009).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Reads a length-prefixed, NUL-terminated AJP/1.3 string from `buf` at `*off`.
fn read_ajp_str<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a str> {
    let raw_len = c_be_u16(buf, *off)?;
    *off = off.checked_add(2)?;
    if raw_len == 0xFFFF {
        return Some("");
    }
    let len = usize::from(raw_len);
    let end = off.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(*off..end)?).ok()?;
    let nul = *buf.get(end)?;
    if nul != 0x00 {
        return None;
    }
    *off = end.checked_add(1)?;
    Some(s)
}

/// Attempts to dissect an `ajp13` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ajp13(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let magic = c_be_u16(payload, 0)?;
    if magic != 0x1234 && magic != 0x4142 {
        return None;
    }
    let length = usize::from(c_be_u16(payload, 2)?);
    if length < 1 {
        return None;
    }
    let end = 4usize.checked_add(length)?;
    let msg = payload.get(4..end)?;
    let code = *msg.first()?;
    if !(1..=10).contains(&code) {
        return None;
    }

    let mut t = String::from("ajp13");
    push_hex(&mut t, "magic", u64::from(magic), 0x1234, 4);
    push_if(&mut t, "code", code, 2);

    if code == 2 && msg.len() >= 19 {
        let method = *msg.get(1)?;
        let mut off = 2usize;
        let httpver = read_ajp_str(msg, &mut off)?;
        let uri = read_ajp_str(msg, &mut off)?;
        let remoteaddr = read_ajp_str(msg, &mut off)?;
        let remotehost = read_ajp_str(msg, &mut off)?;
        let servername = read_ajp_str(msg, &mut off)?;
        let serverport = c_be_u16(msg, off)?;
        off = off.checked_add(2)?;
        let isssl_byte = *msg.get(off)?;
        if isssl_byte > 1 {
            return None;
        }
        off = off.checked_add(1)?;
        let hdrcount = c_be_u16(msg, off)?;
        if hdrcount > 64 {
            return None;
        }
        off = off.checked_add(2)?;
        for _ in 0..hdrcount {
            let tag = c_be_u16(msg, off)?;
            if (tag & 0xFF00) == 0xA000 {
                off = off.checked_add(2)?;
            } else {
                let _ = read_ajp_str(msg, &mut off)?;
            }
            let _ = read_ajp_str(msg, &mut off)?;
        }
        // Skip optional AJP/1.3 request attributes until 0xFF terminator.
        let mut attr_guard = 0usize;
        while let Some(&attr) = msg.get(off) {
            off = off.checked_add(1)?;
            if attr == 0xFF {
                break;
            }
            if attr_guard >= 32 {
                return None;
            }
            attr_guard += 1;
            if attr == 0x0A {
                let _ = read_ajp_str(msg, &mut off)?;
            }
            let _ = read_ajp_str(msg, &mut off)?;
        }
        push_if(&mut t, "method", method, 2);
        push_str_if(&mut t, "httpver", httpver, "HTTP/1.1");
        push_str_if(&mut t, "uri", uri, "/");
        push_str_if(&mut t, "remoteaddr", remoteaddr, "10.0.0.1");
        push_str_if(&mut t, "remotehost", remotehost, "client");
        push_str_if(&mut t, "servername", servername, "localhost");
        push_if(&mut t, "serverport", serverport, 80);
        push_bool_if(&mut t, "isssl", isssl_byte != 0, false);
        push_if(&mut t, "hdrcount", hdrcount, 0);
    }

    Some(sd(
        Protocol::Ajp13,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}

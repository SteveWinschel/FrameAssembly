//! X Display Manager Control Protocol (XDMCP) (`xdmcp`) reverse decompiler.
//!
//! Standard: X Consortium XDMCP Specification (UDP 177).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads an XDMCP `ARRAY8` (`u16_be len` + bytes) advancing `pos`.
fn read_array8<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::from(c_be_u16(data, *pos)?);
    let start = pos.checked_add(2)?;
    let end = start.checked_add(len)?;
    let slice = data.get(start..end)?;
    *pos = end;
    Some(slice)
}

/// Attempts to dissect an `xdmcp` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xdmcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let ver = c_be_u16(payload, 0)?;
    let opcode = c_be_u16(payload, 2)?;
    let body_len = usize::from(c_be_u16(payload, 4)?);
    if ver != 1 || !(1..=14).contains(&opcode) {
        return None;
    }
    let end = 6usize.checked_add(body_len)?;
    if end > payload.len() {
        return None;
    }
    let body = payload.get(6..end)?;

    let mut tokens = String::from("xdmcp");
    push_if(&mut tokens, "xdmcpver", ver, 1);
    push_if(&mut tokens, "opcode", opcode, 2);

    let mut pos = 0usize;
    match opcode {
        1..=4 => {
            let count = *body.get(pos)?;
            pos += 1;
            if count >= 1 {
                let auth = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
                push_str_if(&mut tokens, "authname", auth, "");
            }
        }
        5 | 6 => {
            let auth = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            let host = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            let status = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            push_str_if(&mut tokens, "authname", auth, "");
            push_str_if(&mut tokens, "hostname", host, "");
            push_str_if(&mut tokens, "statusmsg", status, "");
        }
        7 => {
            let dnum = c_be_u16(body, pos)?;
            pos += 2;
            let auth = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            let adata = read_array8(body, &mut pos)?;
            let mproto = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            let mdata = read_array8(body, &mut pos)?;
            let manuf = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            push_if(&mut tokens, "displaynum", dnum, 0);
            push_str_if(&mut tokens, "authname", auth, "");
            push_bytes_if(&mut tokens, "authdata", adata, &[]);
            push_str_if(&mut tokens, "mproto", mproto, "MIT-MAGIC-COOKIE-1");
            push_bytes_if(&mut tokens, "mdata", mdata, &[]);
            push_str_if(&mut tokens, "manufid", manuf, "");
        }
        8 | 10 | 13 => {
            let sid = c_be_u32(body, pos)?;
            let dnum = c_be_u16(body, pos + 4)?;
            pos += 6;
            let dclass = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            let auth = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            let adata = read_array8(body, &mut pos)?;
            push_if(&mut tokens, "sessionid", sid, 0);
            push_if(&mut tokens, "displaynum", dnum, 0);
            push_str_if(&mut tokens, "dispclass", dclass, "");
            push_str_if(&mut tokens, "authname", auth, "");
            push_bytes_if(&mut tokens, "authdata", adata, &[]);
        }
        9 | 11 | 12 => {
            let sid = c_be_u32(body, pos)?;
            pos += 4;
            let status = core::str::from_utf8(read_array8(body, &mut pos)?).ok()?;
            push_if(&mut tokens, "sessionid", sid, 0);
            push_str_if(&mut tokens, "statusmsg", status, "");
        }
        _ => {}
    }

    Some(ProtocolDissection {
        protocol: Protocol::Xdmcp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}

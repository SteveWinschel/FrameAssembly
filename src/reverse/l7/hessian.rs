//! Hessian 2.0 Binary RPC (`hessian`) reverse decompiler.
//!
//! Standard: Caucho Hessian 2.0 Web Services Protocol (<http://hessian.caucho.com/doc/hessian-ws.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `hessian` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hessian(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"POST ") || payload.starts_with(b"HTTP/1.");
    if !is_http || find_subslice(payload, b"application/x-hessian").is_none() {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("hessian");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let _method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "uri", uri, "/hessian");
        push_str_if(&mut t, "hosthdr", hosthdr, "rpc.example.test");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    let rpc = body.get(..used)?;
    if rpc.len() >= 4 && rpc[0] == b'H' {
        push_if(&mut t, "hmajor", rpc[1], 2);
        push_if(&mut t, "hminor", rpc[2], 0);
        let op = core::str::from_utf8(rpc.get(3..4)?).ok()?;
        push_str_if(&mut t, "op", op, "C");
        if rpc[3] == b'C' && rpc.len() >= 6 {
            let mlen = usize::from(rpc[4]);
            let method = core::str::from_utf8(rpc.get(5..5 + mlen)?).ok()?;
            push_str_if(&mut t, "method", method, "ping");
            if let Some(&argc_byte) = rpc.get(5 + mlen)
                && (0x90..=0x9F).contains(&argc_byte)
            {
                push_if(&mut t, "argcount", argc_byte & 0x0F, 0);
            }
        }
    }
    Some(sd(
        Protocol::Hessian,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}

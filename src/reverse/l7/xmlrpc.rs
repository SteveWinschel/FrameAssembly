//! XML-RPC over HTTP (`xmlrpc`) reverse decompiler.
//!
//! Standard: XML-RPC Specification (<http://xmlrpc.com/spec.md>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Extracts the substring between `open` and `close` in `haystack`.
fn between<'a>(haystack: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = haystack.find(open)? + open.len();
    let rest = haystack.get(start..)?;
    let end = rest.find(close)?;
    rest.get(..end)
}

/// Attempts to dissect a `xmlrpc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xmlrpc(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"POST ") || payload.starts_with(b"HTTP/");
    if !is_http {
        return None;
    }
    let has_xmlrpc = payload.windows(12).any(|w| w == b"<methodCall>")
        || payload.windows(16).any(|w| w == b"<methodResponse>");
    if !has_xmlrpc {
        return None;
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_all = payload.get(sep + 4..)?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;

    let mut hosthdr = "xmlrpc.example.test";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().ok();
            }
        }
    }
    let (body_bytes, residual) = if let Some(cl) = content_len
        && cl <= body_all.len()
    {
        (body_all.get(..cl)?, body_all.get(cl..)?)
    } else {
        (body_all, &[][..])
    };
    let xml = core::str::from_utf8(body_bytes).ok()?;
    let isresp = xml.contains("<methodResponse>");

    let mut tokens = String::from("xmlrpc");
    if start.starts_with("HTTP/") {
        let mut parts = start.split(' ');
        let _ver = parts.next()?;
        let status: u16 = parts.next()?.parse().ok()?;
        push_bool_if(&mut tokens, "isresp", isresp, false);
        push_if(&mut tokens, "status", status, 0);
    } else {
        let mut parts = start.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut tokens, "method", method, "POST");
        push_str_if(&mut tokens, "uri", uri, "/RPC2");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "xmlrpc.example.test");
    }

    if isresp {
        if let Some(fc_s) = between(xml, "<int>", "</int>")
            && xml.contains("faultCode")
            && let Ok(fc) = fc_s.parse::<i32>()
        {
            push_if(&mut tokens, "faultcode", fc, 0);
        } else if let Some(p) = between(xml, "<params>", "</params>") {
            push_str_if(&mut tokens, "params", p, "");
        }
    } else {
        if let Some(name) = between(xml, "<methodName>", "</methodName>") {
            push_str_if(&mut tokens, "rpcname", name, "ping");
        }
        if let Some(p) = between(xml, "<params>", "</params>") {
            push_str_if(&mut tokens, "params", p, "");
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Xmlrpc,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

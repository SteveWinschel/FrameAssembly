//! JSON-RPC 2.0 over HTTP (`jsonrpc`) reverse decompiler.
//!
//! Standard: JSON-RPC 2.0 Specification (<https://www.jsonrpc.org/specification>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Extracts a quoted JSON string value following `key`.
fn extract_json_quoted<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let idx = json.find(key)?;
    let rest = json.get(idx + key.len()..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

/// Extracts a JSON token (array, object, number, string, literal) following `key` until `delim`.
fn extract_json_raw<'a>(json: &'a str, key: &str, delim: &str) -> Option<&'a str> {
    let idx = json.find(key)?;
    let rest = json.get(idx + key.len()..)?;
    let end = rest.find(delim)?;
    rest.get(..end)
}

/// Attempts to dissect a `jsonrpc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jsonrpc(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"POST ") || payload.starts_with(b"HTTP/1.");
    if !is_http || find_subslice(payload, b"\"jsonrpc\":\"2.0\"").is_none() {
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

    let mut t = String::from("jsonrpc");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let _method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "hosthdr", hosthdr, "rpc.example.test");
        push_str_if(&mut t, "uri", uri, "/rpc");
    }

    let used = content_len.unwrap_or(body.len()).min(body.len());
    let json = core::str::from_utf8(body.get(..used)?).ok()?;
    if let Some(ver) = extract_json_quoted(json, "\"jsonrpc\":\"") {
        push_str_if(&mut t, "rpcver", ver, "2.0");
    }
    if let Some(m) = extract_json_quoted(json, "\"method\":\"") {
        push_str_if(&mut t, "method", m, "ping");
    }
    if let Some(p) = extract_json_raw(json, "\"params\":", ",\"id\":") {
        push_str_if(&mut t, "params", p, "[]");
    }
    if let Some(r) = extract_json_raw(json, "\"result\":", ",\"id\":") {
        push_str_if(&mut t, "result", r, "");
    }
    if let Some(ec) =
        extract_json_raw(json, "\"code\":", ",\"message\"").and_then(|s| s.parse::<i32>().ok())
    {
        push_if(&mut t, "errcode", ec, 0);
    }
    if let Some(id_s) = extract_json_raw(json, "\"id\":", "}").and_then(|s| s.parse::<u64>().ok()) {
        push_if(&mut t, "rpcid", id_s, 1);
    }
    Some(sd(
        Protocol::Jsonrpc,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}

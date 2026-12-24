//! JSON-RPC 2.0 over HTTP (`jsonrpc`) Layer 7 wire payload builder.
//!
//! Standard: JSON-RPC 2.0 Specification (<https://www.jsonrpc.org/specification>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::JsonrpcSpec;
use crate::builders::WireContext;

/// Builds a `jsonrpc` wire payload from `spec` and `payload_bytes`.
pub fn build_jsonrpc_payload(
    _ctx: &WireContext<'_>,
    spec: &JsonrpcSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let rpcver = spec.rpcver.unwrap_or("2.0");
    let rpcid = spec.rpcid.unwrap_or(1);
    let errcode = spec.errcode.unwrap_or(0);
    let status = spec.status.unwrap_or(0);

    let mut json = String::new();
    let _ = write!(json, "{{\"jsonrpc\":\"{rpcver}\",");
    if errcode != 0 {
        let _ = write!(
            json,
            "\"error\":{{\"code\":{errcode},\"message\":\"error\"}},\"id\":{rpcid}}}"
        );
    } else if let Some(res) = spec.result
        && !res.is_empty()
    {
        let r = crate::parser::unescape_string(res).unwrap_or_else(|_| String::from(res));
        let _ = write!(json, "\"result\":{r},\"id\":{rpcid}}}");
    } else {
        let method = spec.method.unwrap_or("ping");
        let params = match spec.params {
            Some(p) => crate::parser::unescape_string(p).unwrap_or_else(|_| String::from(p)),
            None => String::from("[]"),
        };
        let _ = write!(
            json,
            "\"method\":\"{method}\",\"params\":{params},\"id\":{rpcid}}}"
        );
    }

    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json.len()
        );
    } else {
        let uri = spec.uri.unwrap_or("/rpc");
        let host = spec.hosthdr.unwrap_or("rpc.example.test");
        let _ = write!(
            head,
            "POST {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + json.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(json.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

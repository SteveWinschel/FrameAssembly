//! GraphQL over HTTP (`graphql`) reverse decompiler.
//!
//! Standard: GraphQL over HTTP Spec (<https://graphql.github.io/graphql-over-http/draft/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Returns `true` if `bytes` starts with an HTTP/1.x request or status line.
fn is_http_like(bytes: &[u8]) -> bool {
    bytes.starts_with(b"GET ") || bytes.starts_with(b"POST ") || bytes.starts_with(b"HTTP/1.")
}

/// Extracts a simple JSON string field value by exact key name.
fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let idx = json.find(key)?;
    let rest = json.get(idx + key.len()..)?;
    let mut chars = rest.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// Attempts to dissect a `graphql` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_graphql(payload: &[u8]) -> Option<ProtocolDissection> {
    if !is_http_like(payload)
        || (find_subslice(payload, b"/graphql").is_none()
            && find_subslice(payload, b"graphql-response+json").is_none())
    {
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

    let mut t = String::from("graphql");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "POST");
        push_str_if(&mut t, "uri", uri, "/graphql");
        push_str_if(&mut t, "hosthdr", hosthdr, "api.example.test");
    }

    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let json = core::str::from_utf8(body.get(..used)?).ok()?;
        if let Some(q) = extract_json_str(json, "\"query\":\"") {
            push_str_if(&mut t, "query", &q, "{ __typename }");
            if let Some(op) = extract_json_str(json, "\"operationName\":\"") {
                push_str_if(&mut t, "opname", &op, "");
            }
            if let Some(vi) = json.find("\"variables\":")
                && let Some(end) = json.strip_suffix('}')
                && let Some(vslice) = end.get(vi + 12..)
            {
                push_str_if(&mut t, "variables", vslice, "");
            }
        } else {
            push_str_if(&mut t, "body", json, "");
        }
    }
    Some(sd(
        Protocol::Graphql,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}

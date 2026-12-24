//! GraphQL over HTTP (`graphql`) Layer 7 wire payload builder.
//!
//! Standard: GraphQL over HTTP Spec (<https://graphql.github.io/graphql-over-http/draft/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GraphqlSpec;
use crate::builders::WireContext;

/// Escapes `s` for inclusion inside a JSON double-quoted string literal.
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Builds a `graphql` wire payload from `spec` and `payload_bytes`.
pub fn build_graphql_payload(
    _ctx: &WireContext<'_>,
    spec: &GraphqlSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let body_text = match spec.body {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => {
            let mut j = String::from("{\"query\":");
            push_json_str(&mut j, spec.query.unwrap_or("{ __typename }"));
            if let Some(op) = spec.opname
                && !op.is_empty()
            {
                j.push_str(",\"operationName\":");
                push_json_str(&mut j, op);
            }
            if let Some(vars) = spec.variables
                && !vars.is_empty()
            {
                let v = crate::parser::unescape_string(vars).unwrap_or_else(|_| String::from(vars));
                let _ = write!(j, ",\"variables\":{v}");
            }
            j.push('}');
            j
        }
    };

    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/graphql-response+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_text.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let uri = spec.uri.unwrap_or("/graphql");
        let host = spec.hosthdr.unwrap_or("api.example.test");
        let _ = write!(head, "{method} {uri} HTTP/1.1\r\nHost: {host}\r\n");
        if method == "POST" {
            let _ = write!(
                head,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_text.len()
            );
        }
        head.push_str("Connection: close\r\n\r\n");
    }
    let mut out = Vec::with_capacity(head.len() + body_text.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    if status != 0 || spec.method.unwrap_or("POST") == "POST" {
        out.extend_from_slice(body_text.as_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

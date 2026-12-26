//! Simple Certificate Enrollment Protocol (SCEP) (`scep`) reverse decompiler.
//!
//! Standard: RFC 8894 (<https://datatracker.ietf.org/doc/html/rfc8894>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Finds the end of the HTTP header block (`\r\n\r\n`) and returns `(head_str, body_bytes)`.
fn split_http(payload: &[u8]) -> Option<(&str, &[u8])> {
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body = payload.get(sep.checked_add(4)?..)?;
    Some((head, body))
}

/// Attempts to dissect a `scep` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scep(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::scep::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Scep,
            tokens: String::from("scep"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    let (head, body) = split_http(payload)?;
    let mut lines = head.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut contenttype = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("content-type") {
                contenttype = val;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().ok();
            }
        }
    }
    let (used_body, residual) = match content_len {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        Some(_) => return None,
        None => (body, &[][..]),
    };

    let mut tokens = String::from("scep");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code_str = rest.split_whitespace().next()?;
        let status: u16 = code_str.parse().ok()?;
        let ct_lower = contenttype.to_ascii_lowercase();
        if !ct_lower.contains("application/x-pki-message")
            && !ct_lower.contains("application/x-x509-ca-cert")
            && !ct_lower.contains("application/x-x509-ca-ra-cert")
        {
            return None;
        }
        push_if(&mut tokens, "status", status, 0);
        push_str_if(
            &mut tokens,
            "contenttype",
            contenttype,
            "application/x-pki-message",
        );
        push_bytes_if(&mut tokens, "body", used_body, &[]);
    } else {
        let mut parts = start_line.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") {
            return None;
        }
        let query = uri.strip_prefix("/cgi-bin/pkiclient.exe?")?;
        let mut operation = "";
        let mut message = "";
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("operation=") {
                operation = v;
            } else if let Some(v) = pair.strip_prefix("message=") {
                message = v;
            }
        }
        if operation.is_empty() {
            return None;
        }
        let default_method = if !used_body.is_empty() { "POST" } else { "GET" };
        let default_ct = if !used_body.is_empty() {
            "application/x-pki-message"
        } else {
            ""
        };
        push_str_if(&mut tokens, "method", method, default_method);
        push_str_if(&mut tokens, "operation", operation, "GetCACaps");
        push_str_if(&mut tokens, "message", message, "");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "scep.example.test");
        push_str_if(&mut tokens, "contenttype", contenttype, default_ct);
        push_bytes_if(&mut tokens, "body", used_body, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Scep,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

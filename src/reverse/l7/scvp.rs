//! Server-Based Certificate Validation Protocol (SCVP) (`scvp`) reverse decompiler.
//!
//! Standard: RFC 5055 (<https://datatracker.ietf.org/doc/html/rfc5055>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default 8-byte DER SCVP body preserved in `DEFAULT_BODY`.
const DEFAULT_REQDER: &[u8] = &[0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00];

/// Attempts to dissect a `scvp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scvp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::scvp::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Scvp,
            tokens: String::from("scvp"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body = payload.get(sep.checked_add(4)?..)?;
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

    let ct_lower = contenttype.to_ascii_lowercase();
    let mut tokens = String::from("scvp");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        if !ct_lower.starts_with("application/scvp-") {
            return None;
        }
        let status: u16 = rest.split_whitespace().next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
        push_str_if(
            &mut tokens,
            "contenttype",
            contenttype,
            "application/scvp-cv-response",
        );
        push_bytes_if(&mut tokens, "reqder", used_body, DEFAULT_REQDER);
    } else {
        let mut parts = start_line.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") {
            return None;
        }
        if !ct_lower.starts_with("application/scvp-") && !uri.starts_with("/scvp") {
            return None;
        }
        push_str_if(&mut tokens, "method", method, "POST");
        push_str_if(&mut tokens, "uri", uri, "/scvp");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "scvp.example.test");
        push_str_if(
            &mut tokens,
            "contenttype",
            contenttype,
            "application/scvp-cv-request",
        );
        push_bytes_if(&mut tokens, "reqder", used_body, DEFAULT_REQDER);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Scvp,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

//! SOAP 1.2 Envelope over HTTP (`soap`) reverse decompiler.
//!
//! Standard: W3C SOAP Version 1.2 Part 1 (<https://www.w3.org/TR/soap12/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Returns `true` if `payload` looks like a SOAP 1.1 or 1.2 HTTP message.
fn is_soap_http(payload: &[u8]) -> bool {
    let is_http = payload.starts_with(b"POST ") || payload.starts_with(b"HTTP/");
    if !is_http {
        return false;
    }
    payload.windows(20).any(|w| w == b"application/soap+xml")
        || payload
            .windows(11)
            .any(|w| w.eq_ignore_ascii_case(b"soapaction:"))
        || payload.windows(9).any(|w| w == b"Envelope>")
}

/// Extracts the substring between `open` and `close` in `haystack`.
fn between<'a>(haystack: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = haystack.find(open)? + open.len();
    let rest = haystack.get(start..)?;
    let end = rest.find(close)?;
    rest.get(..end)
}

/// Attempts to dissect a `soap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_soap(payload: &[u8]) -> Option<ProtocolDissection> {
    if !is_soap_http(payload) {
        return None;
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_all = payload.get(sep + 4..)?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;

    let mut hosthdr = "soap.example.test";
    let mut action = "";
    let mut content_type = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("soapaction") {
                action = val.trim_matches('"');
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type = val;
                if let Some(a) = between(val, "action=\"", "\"") {
                    action = a;
                }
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
    let soapver = if xml.contains("schemas.xmlsoap.org/soap/envelope/")
        || content_type.starts_with("text/xml")
    {
        "1.1"
    } else {
        "1.2"
    };

    let mut tokens = String::from("soap");
    push_str_if(&mut tokens, "soapver", soapver, "1.2");
    push_str_if(&mut tokens, "action", action, "");
    if start.starts_with("HTTP/") {
        let mut parts = start.split(' ');
        let _ver = parts.next()?;
        let status: u16 = parts.next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
    } else {
        let mut parts = start.split(' ');
        let _method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut tokens, "uri", uri, "/soap");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "soap.example.test");
    }

    if let Some(inner) = between(xml, "<soap:Body>", "</soap:Body>") {
        if let Some(fc) = between(inner, "<soap:Value>", "</soap:Value>")
            .or_else(|| between(inner, "<faultcode>", "</faultcode>"))
        {
            push_str_if(&mut tokens, "faultcode", fc, "");
        } else {
            push_str_if(&mut tokens, "bodyelem", inner, "<Ping/>");
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Soap,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

//! WebDAV HTTP Extensions (`webdav`) reverse decompiler.
//!
//! Standard: RFC 4918 (<https://datatracker.ietf.org/doc/html/rfc4918>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Returns `true` if `payload` begins with a WebDAV HTTP method.
fn is_webdav_method(payload: &[u8]) -> bool {
    payload.starts_with(b"PROPFIND ")
        || payload.starts_with(b"PROPPATCH ")
        || payload.starts_with(b"MKCOL ")
        || payload.starts_with(b"COPY ")
        || payload.starts_with(b"MOVE ")
        || payload.starts_with(b"LOCK ")
        || payload.starts_with(b"UNLOCK ")
}

/// Attempts to dissect a `webdav` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_webdav(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_resp = payload.starts_with(b"HTTP/")
        && (payload
            .windows(6)
            .any(|w| w.eq_ignore_ascii_case(b"\r\ndav:"))
            || payload.windows(12).any(|w| w == b"Multi-Status"));
    if !is_webdav_method(payload) && !is_resp {
        return None;
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_all = payload.get(sep + 4..)?;

    let mut lines = head.split("\r\n");
    let start = lines.next()?;
    let mut hosthdr = "dav.example.test";
    let mut depth = "1";
    let mut destination = "";
    let mut overwrite = "";
    let mut locktoken = "";
    let mut content_len: Option<usize> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("depth") {
                depth = val;
            } else if k.eq_ignore_ascii_case("destination") {
                destination = val;
            } else if k.eq_ignore_ascii_case("overwrite") {
                overwrite = val;
            } else if k.eq_ignore_ascii_case("lock-token") {
                locktoken = val;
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
    let body = core::str::from_utf8(body_bytes).ok()?;

    let mut tokens = String::from("webdav");
    if is_resp {
        let mut parts = start.split(' ');
        let _ver = parts.next()?;
        let status: u16 = parts.next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
        push_str_if(&mut tokens, "locktoken", locktoken, "");
        push_str_if(&mut tokens, "body", body, "");
    } else {
        let mut parts = start.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut tokens, "method", method, "PROPFIND");
        push_str_if(&mut tokens, "uri", uri, "/dav/");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "dav.example.test");
        push_str_if(&mut tokens, "depth", depth, "1");
        push_str_if(&mut tokens, "destination", destination, "");
        push_str_if(&mut tokens, "overwrite", overwrite, "");
        push_str_if(&mut tokens, "locktoken", locktoken, "");
        push_str_if(&mut tokens, "body", body, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Webdav,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

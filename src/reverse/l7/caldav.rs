//! CalDAV Calendaring Extensions (`caldav`) reverse decompiler.
//!
//! Standard: RFC 4791 (<https://datatracker.ietf.org/doc/html/rfc4791>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Default CalDAV XML query body.
const DEFAULT_XML: &str = r#"<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav"/>"#;

/// Attempts to dissect a `caldav` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_caldav(payload: &[u8]) -> Option<ProtocolDissection> {
    // Strictly ordered before webdav on TCP 80.
    let is_caldav = payload.starts_with(b"MKCALENDAR ")
        || (payload.starts_with(b"REPORT ") && find_subslice(payload, b"calendar").is_some())
        || find_subslice(payload, b"text/calendar").is_some()
        || (payload.starts_with(b"HTTP/1.1 ")
            && find_subslice(payload, b"urn:ietf:params:xml:ns:caldav").is_some());
    if !is_caldav {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut depth = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Depth: ") {
            depth = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }

    let mut t = String::from("caldav");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "REPORT");
        if let Some(cal) = uri
            .strip_prefix("/calendars/alice/")
            .and_then(|s| s.strip_suffix('/'))
            .filter(|s| !s.contains('/'))
        {
            push_str_if(&mut t, "calendar", cal, "home");
        } else {
            push_str_if(&mut t, "uri", uri, "/calendars/alice/home/");
        }
        push_str_if(&mut t, "hosthdr", hosthdr, "cal.example.test");
        if !depth.is_empty() {
            push_str_if(&mut t, "depth", depth, "1");
        }
    }

    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let body_str = core::str::from_utf8(body.get(..used)?).ok()?;
        push_str_if(&mut t, "body", body_str, DEFAULT_XML);
    }
    Some(sd(
        Protocol::Caldav,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}

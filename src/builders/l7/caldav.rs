//! CalDAV Calendaring Extensions (`caldav`) Layer 7 wire payload builder.
//!
//! Standard: RFC 4791 (<https://datatracker.ietf.org/doc/html/rfc4791>).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::CaldavSpec;
use crate::builders::WireContext;

/// Default CalDAV XML query body.
const DEFAULT_XML: &str = r#"<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav"/>"#;

/// Builds a `caldav` wire payload from `spec` and `payload_bytes`.
pub fn build_caldav_payload(
    _ctx: &WireContext<'_>,
    spec: &CaldavSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let body_text = match spec.body {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from(DEFAULT_XML),
    };
    let ctype = if body_text.contains("BEGIN:VCALENDAR") {
        "text/calendar"
    } else {
        "application/xml"
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_text.len()
        );
    } else {
        let method = spec.method.unwrap_or("REPORT");
        let uri = match spec.uri {
            Some(u) => String::from(u),
            None => format!("/calendars/alice/{}/", spec.calendar.unwrap_or("home")),
        };
        let host = spec.hosthdr.unwrap_or("cal.example.test");
        let depth = spec.depth.unwrap_or("1");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nDepth: {depth}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_text.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + body_text.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_text.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

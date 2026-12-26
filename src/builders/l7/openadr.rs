//! OpenADR 2.0b / 3.0 (`openadr`) Layer 7 wire payload builder.
//!
//! Standard: OpenADR 2.0b Profile Spec (<https://www.openadr.org/specification>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OpenadrSpec;
use crate::builders::WireContext;

/// Builds a `openadr` wire payload from `spec` and `payload_bytes`.
pub fn build_openadr_payload(
    _ctx: &WireContext<'_>,
    spec: &OpenadrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or("2.0b");
    let is_v3 = ver == "3.0";
    let oadrmsg = spec.oadrmsg.unwrap_or("oadrRequestEvent");
    let reqid = spec.reqid.unwrap_or("1");
    let venid = spec.venid.unwrap_or("ven01");
    let built_body = if let Some(b) = spec.body {
        String::from(b)
    } else if is_v3 {
        let mut j = String::new();
        let _ = write!(
            j,
            "{{\"oadrMsg\":\"{oadrmsg}\",\"requestID\":\"{reqid}\",\"venID\":\"{venid}\""
        );
        if let Some(vtn) = spec.vtnid {
            let _ = write!(j, ",\"vtnID\":\"{vtn}\"");
        }
        if let Some(ev) = spec.eventid {
            let _ = write!(j, ",\"eventID\":\"{ev}\"");
        }
        j.push('}');
        j
    } else {
        let mut x = String::new();
        let _ = write!(
            x,
            "<oadrPayload><{oadrmsg}><requestID>{reqid}</requestID><venID>{venid}</venID>"
        );
        if let Some(vtn) = spec.vtnid {
            let _ = write!(x, "<vtnID>{vtn}</vtnID>");
        }
        if let Some(ev) = spec.eventid {
            let _ = write!(x, "<eventID>{ev}</eventID>");
        }
        let _ = write!(x, "</{oadrmsg}></oadrPayload>");
        x
    };
    let ctype = if is_v3 {
        "application/json"
    } else {
        "application/xml"
    };
    let mut head = String::new();
    if let Some(status) = spec.status {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            400 => "Bad Request",
            404 => "Not Found",
            _ => "OK",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            built_body.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let default_uri = if is_v3 {
            "/openadr3/events"
        } else {
            "/OpenADR2/Simple/2.0b/EiEvent"
        };
        let uri = spec.uri.unwrap_or(default_uri);
        let hosthdr = spec.hosthdr.unwrap_or("vtn.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            built_body.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + built_body.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(built_body.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

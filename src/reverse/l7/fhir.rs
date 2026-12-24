//! HL7 FHIR R4 REST API (`fhir`) reverse decompiler.
//!
//! Standard: HL7 FHIR R4 Specification (<https://hl7.org/fhir/R4/http.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `fhir` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fhir(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"PATCH ")
        || payload.starts_with(b"DELETE ")
        || payload.starts_with(b"HTTP/1.");
    if !is_http
        || (find_subslice(payload, b"application/fhir+").is_none()
            && find_subslice(payload, b"/fhir/").is_none())
    {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut fmt = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line
            .strip_prefix("Accept: ")
            .or_else(|| line.strip_prefix("Content-Type: "))
        {
            fmt = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("fhir");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        let after = uri.strip_prefix("/fhir/")?;
        push_str_if(&mut t, "method", method, "GET");
        if let Some((res, id)) = after.split_once('/') {
            push_str_if(&mut t, "resource", res, "Patient");
            push_str_if(&mut t, "resourceid", id, "123");
        } else {
            push_str_if(&mut t, "resource", after, "Patient");
            push_str_if(&mut t, "resourceid", "", "123");
        }
        push_str_if(&mut t, "hosthdr", hosthdr, "fhir.example.test");
    }
    if !fmt.is_empty() {
        push_str_if(&mut t, "format", fmt, "application/fhir+json");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let bstr = core::str::from_utf8(body.get(..used)?).ok()?;
        push_str_if(&mut t, "body", bstr, "");
    }
    Some(sd(
        Protocol::Fhir,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}

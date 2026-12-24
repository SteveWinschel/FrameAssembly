//! HL7 FHIR R4 REST API (`fhir`) Layer 7 wire payload builder.
//!
//! Standard: HL7 FHIR R4 Specification (<https://hl7.org/fhir/R4/http.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::FhirSpec;
use crate::builders::WireContext;

/// Builds a `fhir` wire payload from `spec` and `payload_bytes`.
pub fn build_fhir_payload(
    _ctx: &WireContext<'_>,
    spec: &FhirSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let fmt = spec.format.unwrap_or("application/fhir+json");
    let body_text = match spec.body {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::new(),
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: {fmt}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_text.len()
        );
    } else {
        let method = spec.method.unwrap_or("GET");
        let resource = spec.resource.unwrap_or("Patient");
        let resid = spec.resourceid.unwrap_or("123");
        let host = spec.hosthdr.unwrap_or("fhir.example.test");
        let _ = write!(head, "{method} /fhir/{resource}");
        if !resid.is_empty() {
            let _ = write!(head, "/{resid}");
        }
        let _ = write!(head, " HTTP/1.1\r\nHost: {host}\r\nAccept: {fmt}\r\n");
        if !body_text.is_empty() {
            let _ = write!(
                head,
                "Content-Type: {fmt}\r\nContent-Length: {}\r\n",
                body_text.len()
            );
        }
        head.push_str("Connection: close\r\n\r\n");
    }
    let mut out = Vec::with_capacity(head.len() + body_text.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_text.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

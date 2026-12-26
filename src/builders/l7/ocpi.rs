//! Open Charge Point Interface (OCPI 2.2.1) (`ocpi`) Layer 7 wire payload builder.
//!
//! Standard: EVRoaming Foundation OCPI 2.2.1 (<https://github.com/ocpi/ocpi/tree/release-2.2.1-bugfixes>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OcpiSpec;
use crate::builders::WireContext;

/// Default OCPI 2.2.1 JSON response envelope.
pub(crate) const DEFAULT_RESPONSE_BODY: &str =
    "{\"status_code\":1000,\"timestamp\":\"2026-01-01T00:00:00Z\"}";

/// Builds a `ocpi` wire payload from `spec` and `payload_bytes`.
pub fn build_ocpi_payload(
    _ctx: &WireContext<'_>,
    spec: &OcpiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let reqid = spec.reqid.unwrap_or("1");
    let mut head = String::new();
    let body_str = if let Some(status) = spec.status {
        let b = spec.body.unwrap_or(DEFAULT_RESPONSE_BODY);
        let reason = match status {
            200 => "OK",
            201 => "Created",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            _ => "OK",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Request-ID: {reqid}\r\nConnection: close\r\n\r\n",
            b.len()
        );
        b
    } else {
        let method = spec.method.unwrap_or("GET");
        let ver = spec.ocpiversion.unwrap_or("2.2.1");
        let module = spec.module.unwrap_or("locations");
        let hosthdr = spec.hosthdr.unwrap_or("cpo.example.test");
        let token = spec.token.unwrap_or("exampletoken");
        let b = spec.body.unwrap_or("");
        let _ = write!(head, "{method} /ocpi/{ver}/{module}");
        if spec.country.is_some() || spec.partyid.is_some() {
            let country = spec.country.unwrap_or("NL");
            let partyid = spec.partyid.unwrap_or("CPO");
            let _ = write!(head, "/{country}/{partyid}");
        }
        let _ = write!(
            head,
            " HTTP/1.1\r\nHost: {hosthdr}\r\nAuthorization: Token {token}\r\nX-Request-ID: {reqid}\r\n"
        );
        if !b.is_empty() {
            let _ = write!(
                head,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            );
        }
        head.push_str("Connection: close\r\n\r\n");
        b
    };
    let mut out = Vec::with_capacity(head.len() + body_str.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_str.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

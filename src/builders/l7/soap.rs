//! SOAP 1.2 Envelope over HTTP (`soap`) Layer 7 wire payload builder.
//!
//! Standard: W3C SOAP Version 1.2 Part 1 (<https://www.w3.org/TR/soap12/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SoapSpec;
use crate::builders::WireContext;

/// Default zero-modifier `soap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x4F, 0x53, 0x54, 0x20, 0x2F, 0x73, 0x6F, 0x61, 0x70, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F,
    0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x73, 0x6F, 0x61, 0x70, 0x2E,
    0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x0D, 0x0A, 0x43, 0x6F,
    0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D, 0x54, 0x79, 0x70, 0x65, 0x3A, 0x20, 0x61, 0x70, 0x70, 0x6C,
    0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2F, 0x73, 0x6F, 0x61, 0x70, 0x2B, 0x78, 0x6D, 0x6C,
    0x3B, 0x20, 0x63, 0x68, 0x61, 0x72, 0x73, 0x65, 0x74, 0x3D, 0x75, 0x74, 0x66, 0x2D, 0x38, 0x0D,
    0x0A, 0x43, 0x6F, 0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D, 0x4C, 0x65, 0x6E, 0x67, 0x74, 0x68, 0x3A,
    0x20, 0x31, 0x31, 0x34, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E,
    0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A, 0x3C, 0x73, 0x6F, 0x61, 0x70,
    0x3A, 0x45, 0x6E, 0x76, 0x65, 0x6C, 0x6F, 0x70, 0x65, 0x20, 0x78, 0x6D, 0x6C, 0x6E, 0x73, 0x3A,
    0x73, 0x6F, 0x61, 0x70, 0x3D, 0x22, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77,
    0x2E, 0x77, 0x33, 0x2E, 0x6F, 0x72, 0x67, 0x2F, 0x32, 0x30, 0x30, 0x33, 0x2F, 0x30, 0x35, 0x2F,
    0x73, 0x6F, 0x61, 0x70, 0x2D, 0x65, 0x6E, 0x76, 0x65, 0x6C, 0x6F, 0x70, 0x65, 0x22, 0x3E, 0x3C,
    0x73, 0x6F, 0x61, 0x70, 0x3A, 0x42, 0x6F, 0x64, 0x79, 0x3E, 0x3C, 0x50, 0x69, 0x6E, 0x67, 0x2F,
    0x3E, 0x3C, 0x2F, 0x73, 0x6F, 0x61, 0x70, 0x3A, 0x42, 0x6F, 0x64, 0x79, 0x3E, 0x3C, 0x2F, 0x73,
    0x6F, 0x61, 0x70, 0x3A, 0x45, 0x6E, 0x76, 0x65, 0x6C, 0x6F, 0x70, 0x65, 0x3E,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Returns the HTTP reason phrase for `status`.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Builds a `soap` wire payload from `spec` and `payload_bytes`.
pub fn build_soap_payload(
    _ctx: &WireContext<'_>,
    spec: &SoapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SoapSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let soapver = spec.soapver.map(dec).unwrap_or_else(|| String::from("1.2"));
    let is_11 = soapver == "1.1";
    let action = spec.action.map(dec).unwrap_or_default();
    let uri = spec.uri.map(dec).unwrap_or_else(|| String::from("/soap"));
    let hosthdr = spec
        .hosthdr
        .map(dec)
        .unwrap_or_else(|| String::from("soap.example.test"));
    let bodyelem = spec
        .bodyelem
        .map(dec)
        .unwrap_or_else(|| String::from("<Ping/>"));
    let faultcode = spec.faultcode.map(dec).unwrap_or_default();

    let ns = if is_11 {
        "http://schemas.xmlsoap.org/soap/envelope/"
    } else {
        "http://www.w3.org/2003/05/soap-envelope"
    };
    let inner = if !faultcode.is_empty() {
        if is_11 {
            alloc::format!("<soap:Fault><faultcode>{faultcode}</faultcode></soap:Fault>")
        } else {
            alloc::format!(
                "<soap:Fault><soap:Code><soap:Value>{faultcode}</soap:Value></soap:Code></soap:Fault>"
            )
        }
    } else {
        bodyelem
    };
    let xml = alloc::format!(
        "<soap:Envelope xmlns:soap=\"{ns}\"><soap:Body>{inner}</soap:Body></soap:Envelope>"
    );

    let mut http = String::with_capacity(140 + xml.len());
    if let Some(status) = spec.status
        && status != 0
    {
        let _ = write!(http, "HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    } else {
        let _ = write!(http, "POST {uri} HTTP/1.1\r\nHost: {hosthdr}\r\n");
    }
    if is_11 {
        http.push_str("Content-Type: text/xml; charset=utf-8\r\n");
        if !action.is_empty() {
            let _ = write!(http, "SOAPAction: \"{action}\"\r\n");
        }
    } else if action.is_empty() {
        http.push_str("Content-Type: application/soap+xml; charset=utf-8\r\n");
    } else {
        let _ = write!(
            http,
            "Content-Type: application/soap+xml; charset=utf-8; action=\"{action}\"\r\n"
        );
    }
    let _ = write!(
        http,
        "Content-Length: {}\r\nConnection: close\r\n\r\n{xml}",
        xml.len()
    );

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

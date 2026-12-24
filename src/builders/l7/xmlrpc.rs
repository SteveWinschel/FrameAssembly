//! XML-RPC over HTTP (`xmlrpc`) Layer 7 wire payload builder.
//!
//! Standard: XML-RPC Specification (<http://xmlrpc.com/spec.md>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::XmlrpcSpec;
use crate::builders::WireContext;

/// Default zero-modifier `xmlrpc` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x4F, 0x53, 0x54, 0x20, 0x2F, 0x52, 0x50, 0x43, 0x32, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F,
    0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x78, 0x6D, 0x6C, 0x72, 0x70,
    0x63, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x0D, 0x0A,
    0x43, 0x6F, 0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D, 0x54, 0x79, 0x70, 0x65, 0x3A, 0x20, 0x74, 0x65,
    0x78, 0x74, 0x2F, 0x78, 0x6D, 0x6C, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D,
    0x4C, 0x65, 0x6E, 0x67, 0x74, 0x68, 0x3A, 0x20, 0x38, 0x34, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E,
    0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D,
    0x0A, 0x3C, 0x3F, 0x78, 0x6D, 0x6C, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3D, 0x22,
    0x31, 0x2E, 0x30, 0x22, 0x3F, 0x3E, 0x3C, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64, 0x43, 0x61, 0x6C,
    0x6C, 0x3E, 0x3C, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64, 0x4E, 0x61, 0x6D, 0x65, 0x3E, 0x70, 0x69,
    0x6E, 0x67, 0x3C, 0x2F, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64, 0x4E, 0x61, 0x6D, 0x65, 0x3E, 0x3C,
    0x70, 0x61, 0x72, 0x61, 0x6D, 0x73, 0x2F, 0x3E, 0x3C, 0x2F, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64,
    0x43, 0x61, 0x6C, 0x6C, 0x3E,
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

/// Builds a `xmlrpc` wire payload from `spec` and `payload_bytes`.
pub fn build_xmlrpc_payload(
    _ctx: &WireContext<'_>,
    spec: &XmlrpcSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == XmlrpcSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let method = spec.method.map(dec).unwrap_or_else(|| String::from("POST"));
    let uri = spec.uri.map(dec).unwrap_or_else(|| String::from("/RPC2"));
    let hosthdr = spec
        .hosthdr
        .map(dec)
        .unwrap_or_else(|| String::from("xmlrpc.example.test"));
    let rpcname = spec
        .rpcname
        .map(dec)
        .unwrap_or_else(|| String::from("ping"));
    let params = spec.params.map(dec).unwrap_or_default();
    let faultcode = spec.faultcode.unwrap_or(0);
    let isresp = spec.isresp.unwrap_or(false) || spec.status.is_some_and(|s| s != 0);

    let params_xml = if params.is_empty() {
        String::from("<params/>")
    } else if params.starts_with("<params") {
        params
    } else {
        alloc::format!("<params>{params}</params>")
    };

    let xml = if isresp {
        if faultcode != 0 {
            alloc::format!(
                "<?xml version=\"1.0\"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>{faultcode}</int></value></member></struct></value></fault></methodResponse>"
            )
        } else {
            alloc::format!("<?xml version=\"1.0\"?><methodResponse>{params_xml}</methodResponse>")
        }
    } else {
        alloc::format!(
            "<?xml version=\"1.0\"?><methodCall><methodName>{rpcname}</methodName>{params_xml}</methodCall>"
        )
    };

    let mut http = String::with_capacity(128 + xml.len());
    if isresp {
        let status = spec.status.filter(|&s| s != 0).unwrap_or(200);
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            reason_phrase(status),
            xml.len()
        );
    } else {
        let _ = write!(
            http,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
    }

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

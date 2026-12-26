//! RESTCONF (YANG over HTTP) (`restconf`) Layer 7 wire payload builder.
//!
//! Standard: RFC 8040 (<https://datatracker.ietf.org/doc/html/rfc8040>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::RestconfSpec;
use crate::builders::WireContext;

/// Builds a `restconf` wire payload from `spec` and `payload_bytes`.
pub fn build_restconf_payload(
    _ctx: &WireContext<'_>,
    spec: &RestconfSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mediatype = spec.mediatype.unwrap_or("application/yang-data+json");
    let body_str = spec.body.unwrap_or("");
    let mut head = String::new();
    if let Some(status) = spec.status {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            400 => "Bad Request",
            404 => "Not Found",
            _ => "OK",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {mediatype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_str.len()
        );
    } else {
        let method = spec.method.unwrap_or("GET");
        let datastore = spec.datastore.unwrap_or("data");
        let hosthdr = spec.hosthdr.unwrap_or("router.example.test");
        let _ = write!(head, "{method} /restconf/{datastore}");
        if datastore != "yang-library-version" {
            let res = spec
                .resource
                .unwrap_or("ietf-interfaces:interfaces")
                .trim_start_matches('/');
            if !res.is_empty() {
                let _ = write!(head, "/{res}");
            }
        }
        let _ = write!(
            head,
            " HTTP/1.1\r\nHost: {hosthdr}\r\nAccept: {mediatype}\r\n"
        );
        if !body_str.is_empty() {
            let _ = write!(
                head,
                "Content-Type: {mediatype}\r\nContent-Length: {}\r\n",
                body_str.len()
            );
        }
        head.push_str("Connection: close\r\n\r\n");
    }
    let mut out = Vec::with_capacity(head.len() + body_str.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_str.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

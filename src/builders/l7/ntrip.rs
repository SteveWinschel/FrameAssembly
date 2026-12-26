//! NTRIP v1/v2 GNSS Corrections (`ntrip`) Layer 7 wire payload builder.
//!
//! Standard: RTCM 10410.1 NTRIP v2 (<https://igs.bkg.bund.de/root_ftp/NTRIP/documentation/NtripDocumentation.pdf>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::NtripSpec;
use crate::builders::WireContext;

/// Builds a `ntrip` wire payload from `spec` and `payload_bytes`.
pub fn build_ntrip_payload(
    _ctx: &WireContext<'_>,
    spec: &NtripSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let ntripver = spec.ntripver.unwrap_or("Ntrip/2.0");
    let useragent = spec.useragent.unwrap_or("NTRIP client/2.0");
    let mut head = String::new();
    if let Some(status) = spec.status {
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            404 => "Not Found",
            _ => "OK",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {status} {reason}\r\nNtrip-Version: {ntripver}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        );
    } else {
        let method = spec.method.unwrap_or("GET");
        let mount = spec.mountpoint.unwrap_or("RTCM3").trim_start_matches('/');
        if method.eq_ignore_ascii_case("SOURCE") {
            let _ = write!(head, "SOURCE /{mount}\r\nSource-Agent: {useragent}\r\n\r\n");
        } else {
            let hosthdr = spec.hosthdr.unwrap_or("caster.example.test:2101");
            let _ = write!(
                head,
                "{method} /{mount} HTTP/1.1\r\nHost: {hosthdr}\r\nUser-Agent: {useragent}\r\nNtrip-Version: {ntripver}\r\n"
            );
            if !body_bytes.is_empty() {
                let _ = write!(head, "Content-Length: {}\r\n", body_bytes.len());
            }
            head.push_str("Connection: close\r\n\r\n");
        }
    }
    let mut out = Vec::with_capacity(head.len() + body_bytes.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

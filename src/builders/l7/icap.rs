//! Internet Content Adaptation Protocol (`icap`, RFC 3507) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire RFC 3507 Internet Content Adaptation Protocol
//! requests (`OPTIONS`, `REQMOD`, `RESPMOD`) and responses (`ICAP/1.0 <status> <reason>`) over
//! TCP port `1344`. Generated requests automatically format IPv4 and bracketed IPv6 target
//! hosts when `uri` is omitted, include compliant `Host`, optional `ISTag`, and `Encapsulated`
//! headers, and ensure Wireshark dissects every ICAP method cleanly without HTTP header errors.
//!
//! Canonical `.frasm` syntax:
//! `a -> b icap [options|reqmod|respmod|response] [status <u16>] [uri <str>] [service <str>] [istag <str>]`

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::*;
use crate::builders::WireContext;

/// Decodes C-style string escapes into UTF-8 text.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| s.to_string())
}

/// Maps an ICAP numeric response status code to its standard RFC 3507 reason phrase.
pub(crate) fn icap_reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "ICAP Service not found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        500 => "Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Overloaded",
        505 => "ICAP Version Not Supported",
        _ => "OK",
    }
}

/// Formats `dst_ip` as an ICAP authority host (`a.b.c.d` or `[ipv6]`).
fn format_icap_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// Builds an RFC 3507 `icap` request or response payload for TCP port `1344`.
///
/// Syntax mapping: `icap [options|reqmod|respmod|response] [status <u16>] [uri <str>] [service <str>] [istag <str>]`
#[doc(alias = "ICAP")]
#[doc(alias = "RFC3507")]
#[doc(alias = "1344")]
pub fn build_icap_payload(
    ctx: &WireContext,
    spec: &IcapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mode = spec.msg_type.unwrap_or("options");
    if mode == "response" {
        let status = spec.status.unwrap_or(200);
        let reason = icap_reason_phrase(status);
        let raw_istag = spec
            .istag
            .map(decode_str_field)
            .unwrap_or_else(|| "FA-ICAP-001".to_string());
        let istag = raw_istag
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(&raw_istag);
        let encap = if payload_bytes.is_empty() {
            "null-body=0"
        } else {
            "res-body=0"
        };
        let hdr = format!(
            "ICAP/1.0 {status} {reason}\r\nISTag: \"{istag}\"\r\nEncapsulated: {encap}\r\n\r\n"
        );
        let mut out = Vec::with_capacity(hdr.len() + payload_bytes.len());
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let method = match mode {
        "reqmod" => "REQMOD",
        "respmod" => "RESPMOD",
        _ => "OPTIONS",
    };
    let default_host = format_icap_host(ctx.dst_ip);
    let (target_uri, host_hdr) = if let Some(raw_uri) = spec.uri {
        let uri_str = decode_str_field(raw_uri);
        if let Some(rest) = uri_str
            .strip_prefix("icap://")
            .or_else(|| uri_str.strip_prefix("icaps://"))
        {
            let h = rest.split('/').next().unwrap_or(&default_host);
            let host_val = if h.is_empty() {
                default_host.clone()
            } else {
                h.to_string()
            };
            (uri_str, host_val)
        } else if uri_str.starts_with('/') {
            (format!("icap://{default_host}{uri_str}"), default_host)
        } else {
            (format!("icap://{default_host}/{uri_str}"), default_host)
        }
    } else {
        let svc_decoded = spec
            .service
            .map(decode_str_field)
            .unwrap_or_else(|| "avscan".to_string());
        let svc = svc_decoded.trim_start_matches('/');
        (format!("icap://{default_host}/{svc}"), default_host)
    };

    let encap = if payload_bytes.is_empty() {
        "null-body=0"
    } else {
        "req-body=0"
    };
    let istag_hdr = spec
        .istag
        .map(decode_str_field)
        .map(|raw| {
            let trimmed = raw
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(&raw);
            format!("ISTag: \"{trimmed}\"\r\n")
        })
        .unwrap_or_default();

    let hdr = format!(
        "{method} {target_uri} ICAP/1.0\r\nHost: {host_hdr}\r\n{istag_hdr}Encapsulated: {encap}\r\n\r\n"
    );
    let mut out = Vec::with_capacity(hdr.len() + payload_bytes.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

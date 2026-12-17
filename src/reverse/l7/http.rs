//! Hypertext Transfer Protocol (`http`, RFC 9110 / RFC 9112) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 9110 and RFC 9112 HTTP/1.x
//! request and response frames carried over TCP or SCTP ports `80`, `8080`, `8000`, `443`, `8443`,
//! and `6443`, or identified dynamically via CRLF request/response line signatures. It decodes HTTP
//! request methods (`get`, `post`, `put`, `delete`, `head`, `options`, `patch`, or arbitrary
//! `method`), target `uri`, protocol `version`, numeric `status`, `reason` phrase, `hosthdr`,
//! `useragent`, `contenttype`, custom `header` pairs, and UTF-8 `body` or binary residual
//! payloads while eliding default `User-Agent: FrameAssembly/<version>` and matching `Content-Length`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, sd};

use super::{attach_text_body, first_crlf_line, push_str_mod, quote_web_str, split_crlf_headers};

/// Default HTTP request `User-Agent` value synthesized when `useragent` is omitted.
const DEFAULT_HTTP_USER_AGENT: &str = concat!("FrameAssembly/", env!("CARGO_PKG_VERSION"));

/// Checks whether `payload` begins with an HTTP/1.x or HTTP/2.x request or response line.
pub(crate) fn is_http_signature(payload: &[u8]) -> bool {
    let Some(line) = first_crlf_line(payload) else {
        return false;
    };
    if line.starts_with("HTTP/1.") || line.starts_with("HTTP/2.") {
        return true;
    }
    !line.starts_with("M-SEARCH ")
        && !line.starts_with("NOTIFY ")
        && (line.contains(" HTTP/1.") || line.contains(" HTTP/2."))
}

/// Computes the default HTTP `Host` header synthesized for `(dst_ip, dst_port)` when `hosthdr` is omitted.
fn default_http_host_hdr(dst_ip: Option<IpAddr>, dst_port: u16) -> Option<String> {
    let ip = dst_ip?;
    let base = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    if dst_port != 80 && dst_port != 0 {
        Some(format!("{base}:{dst_port}"))
    } else {
        Some(base)
    }
}

/// Dissects an RFC 9110 / RFC 9112 HTTP/1.x request or response frame.
pub(crate) fn dissect_http(
    payload: &[u8],
    dst_ip: Option<IpAddr>,
    dst_port: u16,
) -> Option<ProtocolDissection> {
    let (hdr_str, body_bytes) = split_crlf_headers(payload)?;
    let mut lines = hdr_str.split("\r\n");
    let first_line = lines.next()?;
    let header_lines: Vec<&str> = lines.collect();

    let mut tokens = String::from("http");

    if let Some(after_http) = first_line.strip_prefix("HTTP/") {
        let (version, status_and_reason) = after_http.split_once(' ')?;
        let (status_str, reason) = status_and_reason
            .split_once(' ')
            .unwrap_or((status_and_reason, ""));
        let status: u16 = status_str.parse().ok()?;

        if version != "1.1" {
            push_str_mod(&mut tokens, "version", version);
        }
        let _ = write!(tokens, " status {status}");
        if reason != "OK" {
            push_str_mod(&mut tokens, "reason", reason);
        }

        let forbid_cl = (100..=199).contains(&status) || status == 204 || status == 304;
        let (mut custom_started, mut content_type_used) = (false, false);
        for (idx, &hline) in header_lines.iter().enumerate() {
            let (k, v) = hline.split_once(": ")?;
            if !forbid_cl
                && idx + 1 == header_lines.len()
                && k == "Content-Length"
                && v.parse::<usize>().ok() == Some(body_bytes.len())
            {
                continue;
            }
            if !custom_started && !content_type_used && k == "Content-Type" {
                push_str_mod(&mut tokens, "contenttype", v);
                content_type_used = true;
            } else {
                custom_started = true;
                let _ = write!(tokens, " header {} {}", quote_web_str(k), quote_web_str(v));
            }
        }
    } else {
        let (method, rest) = first_line.split_once(' ')?;
        let (uri, http_ver) = rest.split_once(' ')?;
        let version = http_ver.strip_prefix("HTTP/")?;

        if matches!(
            method,
            "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH"
        ) {
            let _ = write!(tokens, " {}", method.to_ascii_lowercase());
        } else {
            push_str_mod(&mut tokens, "method", method);
        }
        if uri != "/" {
            push_str_mod(&mut tokens, "uri", uri);
        }
        if version != "1.1" {
            push_str_mod(&mut tokens, "version", version);
        }

        let omit_zero_cl = matches!(
            method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "DELETE"
        );
        let default_host = default_http_host_hdr(dst_ip, dst_port);
        let (mut host_val, mut ua_seen, mut ct_seen, mut custom_started) =
            (None, false, false, false);
        let mut deferred_headers: Vec<(&str, &str)> = Vec::new();
        for (idx, &hline) in header_lines.iter().enumerate() {
            let (k, v) = hline.split_once(": ")?;
            if idx + 1 == header_lines.len()
                && k.eq_ignore_ascii_case("Content-Length")
                && (!body_bytes.is_empty() || !omit_zero_cl)
                && v.parse::<usize>().ok() == Some(body_bytes.len())
            {
                continue;
            }
            if host_val.is_none() && k.eq_ignore_ascii_case("Host") {
                host_val = Some((k, v));
            } else if !custom_started && !ct_seen && !ua_seen && k == "User-Agent" {
                if v != DEFAULT_HTTP_USER_AGENT {
                    push_str_mod(&mut tokens, "useragent", v);
                }
                ua_seen = true;
            } else if !custom_started && !ct_seen && k == "Content-Type" {
                push_str_mod(&mut tokens, "contenttype", v);
                ct_seen = true;
            } else {
                custom_started = true;
                deferred_headers.push((k, v));
            }
        }
        let (host_key, host_v) = host_val?;
        let can_elide_host = host_key == "Host"
            && default_host
                .as_deref()
                .is_some_and(|def| def == host_v);
        if !can_elide_host {
            push_str_mod(&mut tokens, "hosthdr", host_v);
        }
        for (k, v) in deferred_headers {
            let _ = write!(tokens, " header {} {}", quote_web_str(k), quote_web_str(v));
        }
    }

    let residual_payload = attach_text_body(&mut tokens, "body", body_bytes);
    Some(sd(Protocol::Http, tokens, residual_payload))
}

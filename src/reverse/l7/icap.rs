//! Internet Content Adaptation Protocol (`icap`, RFC 3507) Layer 7 decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 3507 Internet Content
//! Adaptation Protocol requests (`OPTIONS`, `REQMOD`, `RESPMOD`) and status responses
//! (`ICAP/1.0 <status> <reason>`) carried by default over TCP port `1344`. It checks header
//! framing safely, extracts target `uri` or local adaptation `service`, `status` codes, and
//! `ISTag` tokens, preserves encapsulated trailing bodies cleanly, and supports universal TCP,
//! UDP, and SCTP transport carriers.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use core::net::IpAddr;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::icap::icap_reason_phrase;
use crate::reverse::{ProtocolDissection, sd_tp};

use super::{first_crlf_line, push_str_mod, split_crlf_headers};

/// Checks whether `payload` begins with a valid ICAP/1.0 request or response start line.
pub(crate) fn is_icap_signature(payload: &[u8]) -> bool {
    let Some(line) = first_crlf_line(payload) else {
        return false;
    };
    line.starts_with("ICAP/1.0 ")
        || ((line.starts_with("OPTIONS ")
            || line.starts_with("REQMOD ")
            || line.starts_with("RESPMOD "))
            && line.ends_with(" ICAP/1.0"))
}

/// Formats an `IpAddr` to match the ICAP builder's default `Host` header representation.
fn format_icap_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => alloc::format!("{v4}"),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// Parses an RFC 3507 header line into `(key, value)`.
fn split_header(line: &str) -> Option<(&str, &str)> {
    line.split_once(": ")
}

/// Unquotes a quoted `ISTag` value (`"FA-ICAP-001"` -> `FA-ICAP-001`).
fn unquote_istag(raw: &str) -> Option<&str> {
    raw.strip_prefix('"')?.strip_suffix('"')
}

/// Dissects an RFC 3507 `icap` TCP, UDP, or SCTP payload into canonical `.frasm` tokens.
pub(crate) fn dissect_icap(
    transport: TransportProto,
    payload: &[u8],
    dst_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    if !is_icap_signature(payload) {
        return None;
    }
    let (hdr_str, body_bytes) = split_crlf_headers(payload)?;
    let mut lines = hdr_str.split("\r\n");
    let start_line = lines.next()?;

    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Tcp {
        None
    } else {
        return None;
    };

    let mut host_hdr: Option<&str> = None;
    let mut istag_hdr: Option<&str> = None;
    let mut encap_hdr: Option<&str> = None;
    for hline in lines {
        let (k, v) = split_header(hline)?;
        match k {
            "Host" if host_hdr.is_none() => host_hdr = Some(v),
            "ISTag" if istag_hdr.is_none() => istag_hdr = Some(unquote_istag(v)?),
            "Encapsulated" if encap_hdr.is_none() => encap_hdr = Some(v),
            _ => return None,
        }
    }

    let mut tokens = String::from("icap");
    if let Some(after_ver) = start_line.strip_prefix("ICAP/1.0 ") {
        if host_hdr.is_some() {
            return None;
        }
        let expected_encap = if body_bytes.is_empty() {
            "null-body=0"
        } else {
            "res-body=0"
        };
        if encap_hdr != Some(expected_encap) {
            return None;
        }
        let istag = istag_hdr?;
        let (status_str, reason) = after_ver.split_once(' ')?;
        let status: u16 = status_str.parse().ok()?;
        if reason != icap_reason_phrase(status) {
            return None;
        }
        tokens.push_str(" response");
        if status != 200 {
            let _ = write!(tokens, " status {status}");
        }
        if istag != "FA-ICAP-001" {
            push_str_mod(&mut tokens, "istag", istag);
        }
        return Some(sd_tp(
            Protocol::Icap,
            tokens,
            body_bytes.to_vec(),
            explicit_transport,
        ));
    }

    let expected_encap = if body_bytes.is_empty() {
        "null-body=0"
    } else {
        "req-body=0"
    };
    if encap_hdr != Some(expected_encap) {
        return None;
    }
    let host_val = host_hdr?;
    let (method, rest) = start_line.split_once(' ')?;
    let uri = rest.strip_suffix(" ICAP/1.0")?;
    let mode = match method {
        "OPTIONS" => "options",
        "REQMOD" => "reqmod",
        "RESPMOD" => "respmod",
        _ => return None,
    };
    tokens.push(' ');
    tokens.push_str(mode);

    let default_host_str = dst_ip.map(format_icap_host);
    let matches_dst_host = match default_host_str.as_deref() {
        Some(dh) => host_val == dh,
        None => host_val.trim_matches(['[', ']']).parse::<IpAddr>().is_ok(),
    };

    if matches_dst_host
        && let Some(after_scheme) = uri.strip_prefix("icap://")
        && let Some((uri_host, svc)) = after_scheme.split_once('/')
        && uri_host == host_val
    {
        if svc.is_empty() {
            push_str_mod(&mut tokens, "uri", "/");
        } else if svc != "avscan" {
            push_str_mod(&mut tokens, "service", svc);
        }
    } else {
        push_str_mod(&mut tokens, "uri", uri);
    }

    if let Some(tag) = istag_hdr {
        push_str_mod(&mut tokens, "istag", tag);
    }

    Some(sd_tp(
        Protocol::Icap,
        tokens,
        body_bytes.to_vec(),
        explicit_transport,
    ))
}

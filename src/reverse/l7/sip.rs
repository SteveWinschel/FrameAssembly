//! Session Initiation Protocol (`sip`, RFC 3261) Layer 7 VoIP signaling PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 3261 `sip` signaling requests
//! (`invite`, `ack`, `bye`, `cancel`, `register`, `options`, or `method`) and responses (`status`,
//! `reason`) carried over UDP, TCP, or SCTP ports `5060` and `5061`. It extracts `uri`, `via`,
//! `from`, `to`, `callid`, `cseq`, `contact`, `contenttype`, validates `Max-Forwards: 70`, and
//! decodes SDP `body` payloads while preserving explicit `tcp` or `sctp` transport modifiers.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::ProtocolDissection;

use super::{attach_text_body, first_crlf_line, push_str_mod, split_crlf_headers};

/// Checks whether `payload` begins with a SIP/2.0 request or response line.
pub(crate) fn is_sip_signature(payload: &[u8]) -> bool {
    first_crlf_line(payload).is_some_and(|l| l.starts_with("SIP/2.0 ") || l.ends_with(" SIP/2.0"))
}

/// Computes the synthesized default `Via` header for `(transport, src_ip)` so redundant sender IPs can be elided.
fn expected_default_sip_via(transport: TransportProto, src_ip: Option<IpAddr>) -> Option<String> {
    let ip = src_ip?;
    let tp_str = match transport {
        TransportProto::Tcp => "TCP",
        TransportProto::Sctp => "SCTP",
        _ => "UDP",
    };
    let host = match ip {
        IpAddr::V4(v4) => alloc::format!("{v4}"),
        IpAddr::V6(v6) => alloc::format!("[{v6}]"),
    };
    Some(alloc::format!(
        "SIP/2.0/{tp_str} {host}:5060;branch=z9hG4bK-1"
    ))
}

/// Dissects an RFC 3261 SIP signaling request or response over UDP, TCP, SCTP, DCCP, or UDP-Lite.
pub(crate) fn dissect_sip<'a>(
    payload: &'a [u8],
    transport: TransportProto,
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    let (hdr_str, body_bytes) = split_crlf_headers(payload)?;
    let mut lines = hdr_str.split("\r\n");
    let first_line = lines.next()?;

    let mut tokens = String::from("sip");
    let is_response = first_line.starts_with("SIP/2.0 ");
    let mut req_method = "INVITE";

    if is_response {
        let after_ver = first_line.strip_prefix("SIP/2.0 ")?;
        let (status_str, reason) = after_ver.split_once(' ').unwrap_or((after_ver, ""));
        let status: u16 = status_str.parse().ok()?;
        let _ = write!(tokens, " status {status}");
        if reason != "OK" {
            push_str_mod(&mut tokens, "reason", reason);
        }
    } else {
        let (method, uri) = first_line.strip_suffix(" SIP/2.0")?.split_once(' ')?;
        req_method = method;
        append_sip_method(&mut tokens, method);
        if uri != "sip:service@pbx.local" {
            push_str_mod(&mut tokens, "uri", uri);
        }
    }

    let (
        mut via_opt,
        mut from_opt,
        mut to_opt,
        mut call_id_opt,
        mut contact_opt,
        mut ct_opt,
        mut max_fwd_seen,
    ) = (None, None, None, None, None, None, false);
    let mut cseq_opt: Option<(u32, &str)> = None;
    let mut extra_headers: Vec<(&'a str, &'a str)> = Vec::new();

    for hline in lines {
        let (k, v) = hline.split_once(": ")?;
        if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
            return None;
        }
        match k {
            "Via" if via_opt.is_none() => via_opt = Some(v),
            "From" if from_opt.is_none() => from_opt = Some(v),
            "To" if to_opt.is_none() => to_opt = Some(v),
            "Call-ID" if call_id_opt.is_none() => call_id_opt = Some(v),
            "CSeq" if cseq_opt.is_none() => {
                if let Some((num_s, m_s)) = v.split_once(' ')
                    && let Ok(cseq_num) = num_s.parse::<u32>()
                {
                    cseq_opt = Some((cseq_num, m_s));
                } else {
                    return None;
                }
            }
            "Max-Forwards" if !is_response && !max_fwd_seen && v == "70" => {
                max_fwd_seen = true;
            }
            "Contact" if contact_opt.is_none() && extra_headers.is_empty() => {
                contact_opt = Some(v);
            }
            "Content-Type" if ct_opt.is_none() => ct_opt = Some(v),
            "Content-Length" => {}
            _ => extra_headers.push((k, v)),
        }
    }

    if via_opt.is_none()
        || from_opt.is_none()
        || to_opt.is_none()
        || call_id_opt.is_none()
        || cseq_opt.is_none()
    {
        return None;
    }
    if is_response {
        if let Some((_, cseq_m)) = cseq_opt
            && cseq_m != "INVITE"
        {
            append_sip_method(&mut tokens, cseq_m);
        }
    } else if cseq_opt.is_some_and(|(_, m)| m != req_method) {
        return None;
    }
    let trim_angle = |s: &'a str, suf: &str| {
        s.strip_prefix('<')
            .and_then(|x| x.strip_suffix(suf))
            .unwrap_or(s)
    };
    let default_via = expected_default_sip_via(transport, src_ip);
    if let Some(via) = via_opt
        && default_via.as_deref() != Some(via)
    {
        push_str_mod(&mut tokens, "via", via);
    }
    if let Some(f) = from_opt {
        let f = trim_angle(f, ">;tag=1");
        if f != "sip:alice@pbx" {
            push_str_mod(&mut tokens, "from", f);
        }
    }
    if let Some(t) = to_opt {
        let t = if is_response {
            trim_angle(t, ">;tag=2")
        } else {
            trim_angle(t, ">")
        };
        if t != "sip:bob@pbx" {
            push_str_mod(&mut tokens, "to", t);
        }
    }
    if let Some(cid) = call_id_opt
        && cid != "call123@pbx"
    {
        push_str_mod(&mut tokens, "callid", cid);
    }
    if let Some((cseq_num, _)) = cseq_opt
        && cseq_num != 1
    {
        let _ = write!(tokens, " cseq {cseq_num}");
    }
    if let Some(c) = contact_opt {
        push_str_mod(&mut tokens, "contact", trim_angle(c, ">"));
    }
    if let Some(ct) = ct_opt {
        push_str_mod(&mut tokens, "contenttype", ct);
    }
    for (hk, hv) in extra_headers {
        let _ = write!(
            tokens,
            " header {} {}",
            super::quote_web_str(hk),
            super::quote_web_str(hv)
        );
    }

    let residual_payload = attach_text_body(&mut tokens, "body", body_bytes);
    let explicit_transport = match transport {
        TransportProto::Tcp => Some(TransportProto::Tcp),
        TransportProto::Sctp | TransportProto::Dccp | TransportProto::Udplite => Some(transport),
        TransportProto::Udp => None,
    };
    Some(ProtocolDissection {
        protocol: Protocol::Sip,
        tokens,
        residual_payload,
        explicit_transport,
    })
}

/// Appends the canonical `.frasm` SIP method token or `method "<str>"` modifier.
fn append_sip_method(tokens: &mut String, method: &str) {
    if matches!(
        method,
        "INVITE" | "ACK" | "BYE" | "CANCEL" | "REGISTER" | "OPTIONS"
    ) {
        let _ = write!(tokens, " {}", method.to_ascii_lowercase());
    } else {
        push_str_mod(tokens, "method", method);
    }
}

//! Simple Network Paging Protocol v3 (SNPP) (`snpp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1861 (<https://datatracker.ietf.org/doc/html/rfc1861>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SnppSpec;
use crate::builders::WireContext;

/// Default zero-modifier `snpp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x41, 0x47, 0x45, 0x20, 0x35, 0x35, 0x35, 0x30, 0x31, 0x30, 0x30, 0x0D, 0x0A, 0x4D, 0x45,
    0x53, 0x53, 0x20, 0x41, 0x6C, 0x65, 0x72, 0x74, 0x0D, 0x0A, 0x53, 0x45, 0x4E, 0x44, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `snpp` wire payload from `spec` and `payload_bytes`.
pub fn build_snpp_payload(
    _ctx: &WireContext<'_>,
    spec: &SnppSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SnppSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut text = String::with_capacity(64);
    if let Some(status) = spec.status {
        if let Some(reply) = spec.reply.map(dec).filter(|r| !r.is_empty()) {
            let _ = write!(text, "{status:03} {reply}\r\n");
        } else {
            let _ = write!(text, "{status:03}\r\n");
        }
    } else if let Some(cmd) = spec.command.map(dec) {
        text.push_str(&cmd);
        let upper = cmd.to_ascii_uppercase();
        if upper == "PAGE" {
            if let Some(p) = spec.pagerid.map(dec).filter(|s| !s.is_empty()) {
                let _ = write!(text, " {p}");
            }
        } else if upper == "MESS" {
            if let Some(m) = spec.message.map(dec).filter(|s| !s.is_empty()) {
                let _ = write!(text, " {m}");
            }
        } else if upper == "HOLD" {
            if let Some(h) = spec.holduntil.map(dec).filter(|s| !s.is_empty()) {
                let _ = write!(text, " {h}");
            }
        } else if upper == "COVE" || upper == "COVER" {
            if let Some(c) = spec.covcode {
                let _ = write!(text, " {c}");
            }
        } else if upper == "LEVE" || upper == "LEVEL" {
            if let Some(l) = spec.level {
                let _ = write!(text, " {l}");
            }
        } else if (upper == "ALER" || upper == "ALERT")
            && let Some(a) = spec.alert
        {
            let _ = write!(text, " {}", u8::from(a));
        }
        text.push_str("\r\n");
    } else {
        let pagerid = spec
            .pagerid
            .map(dec)
            .unwrap_or_else(|| String::from("5550100"));
        let message = spec
            .message
            .map(dec)
            .unwrap_or_else(|| String::from("Alert"));
        let _ = write!(text, "PAGE {pagerid}\r\n");
        if let Some(h) = spec.holduntil.map(dec).filter(|s| !s.is_empty()) {
            let _ = write!(text, "HOLD {h}\r\n");
        }
        if let Some(c) = spec.covcode {
            let _ = write!(text, "COVE {c}\r\n");
        }
        if let Some(l) = spec.level {
            let _ = write!(text, "LEVE {l}\r\n");
        }
        if let Some(a) = spec.alert {
            let _ = write!(text, "ALER {}\r\n", u8::from(a));
        }
        let _ = write!(text, "MESS {message}\r\nSEND\r\n");
    }

    let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

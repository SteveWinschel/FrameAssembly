//! Referral Whois (RWhois v1.5) (`rwhois`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2167 (<https://datatracker.ietf.org/doc/html/rfc2167>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::RwhoisSpec;
use crate::builders::WireContext;

/// Builds a `rwhois` wire payload from `spec` and `payload_bytes`.
pub fn build_rwhois_payload(
    _ctx: &WireContext<'_>,
    spec: &RwhoisSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut text = String::new();
    if let Some(dir) = spec.directive {
        if dir == "-limit" {
            let lim = spec.limit.unwrap_or(100);
            let _ = write!(text, "-limit {lim}\r\n");
        } else if let Some(q) = spec.query {
            let _ = write!(text, "{dir} {q}\r\n");
        } else {
            let _ = write!(text, "{dir}\r\n");
        }
    } else if let Some(st) = spec.status {
        if let Some(resp) = spec.response {
            text.push_str(resp);
            if !resp.ends_with('\n') {
                text.push_str("\r\n");
            }
        }
        if let Some(r) = spec.referral {
            let _ = write!(text, "%referral {r}\r\n");
        }
        let _ = write!(text, "{st}\r\n");
    } else if let Some(r) = spec.referral {
        let _ = write!(text, "%referral {r}\r\n");
    } else if let Some(resp) = spec.response {
        text.push_str(resp);
        if !resp.ends_with('\n') {
            text.push_str("\r\n");
        }
    } else {
        if let Some(oc) = spec.objclass {
            let _ = write!(text, "{oc} ");
        }
        if let Some(aa) = spec.autharea {
            let _ = write!(text, "{aa} ");
        }
        let q = spec.query.unwrap_or("10.0.0.0/24");
        let _ = write!(text, "{q}\r\n");
    }
    let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
    out.extend_from_slice(text.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

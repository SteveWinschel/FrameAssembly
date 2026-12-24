//! Kontiki Delivery Protocol (`kdp`) wire payload builder.
//!
//! Standard: Kontiki KDP.

use crate::ast::KdpSpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Builds a `kdp` wire payload from `spec` and `payload_bytes`.
pub fn build_kdp_payload(
    _ctx: &WireContext<'_>,
    spec: &KdpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x7F;
    let ext = spec.encrypted
        || spec.flags.is_some()
        || spec.frag.is_some()
        || spec.seqnum.is_some()
        || spec.acknum2.is_some()
        || spec.body.is_some();

    let xml = if let Some(raw) = spec.xmlbody {
        String::from(raw)
    } else if spec.channelid.is_some() || spec.nodeid.is_some() {
        let mut s = String::from("<kdp");
        if let Some(ch) = spec.channelid {
            s.push_str(&format!(" channel=\"{ch}\""));
        }
        if let Some(nd) = spec.nodeid {
            s.push_str(&format!(" node=\"{nd}\""));
        }
        s.push_str("/>");
        s
    } else {
        String::from("<kdp/>")
    };

    let mut out = Vec::with_capacity(16 + xml.len() + payload_bytes.len());
    if !ext {
        out.push(version);
        out.extend_from_slice(xml.as_bytes());
    } else {
        out.push(0x80 | version);
        out.push(spec.flags.unwrap_or(0) | u8::from(spec.encrypted));
        out.extend_from_slice(&spec.frag.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.seqnum.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.acknum2.unwrap_or(0).to_be_bytes());
        if let Some(ref b) = spec.body {
            out.extend_from_slice(b);
        } else {
            out.extend_from_slice(xml.as_bytes());
        }
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

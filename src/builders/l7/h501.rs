//! ITU-T H.501 Mobility (`h501`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.501 (Annex G).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::H501Spec;
use crate::builders::WireContext;

/// Builds an `h501` wire payload from `spec` and `payload_bytes`.
pub fn build_h501_payload(
    _ctx: &WireContext<'_>,
    spec: &H501Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if let Some(raw) = spec.perbytes.as_deref() {
        let mut out = Vec::with_capacity(raw.len() + payload_bytes.len());
        out.extend_from_slice(raw);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let msgtype = spec.msgtype.unwrap_or(0) & 0x1F;
    let annexgver = spec.annexgver.unwrap_or(0) & 0x0F;
    let seqnum = spec.seqnum.unwrap_or(0);
    let nonstandard = spec.nonstandard.unwrap_or(false);
    let mut opt_flags = 0u8;
    if spec.hopcount.is_some() {
        opt_flags |= 0x01;
    }
    if spec.replyaddr.is_some() {
        opt_flags |= 0x02;
    }
    if nonstandard {
        opt_flags |= 0x04;
    }

    let mut out = Vec::with_capacity(16 + payload_bytes.len());
    out.push(msgtype);
    out.push(0x03 | (annexgver << 4));
    out.extend_from_slice(&seqnum.to_be_bytes());
    out.push(opt_flags);
    out.extend_from_slice(&[0u8; 3]);
    if let Some(hc) = spec.hopcount {
        out.push(hc);
    }
    if let Some(raw_addr) = spec.replyaddr {
        let dec =
            crate::parser::unescape_string(raw_addr).unwrap_or_else(|_| String::from(raw_addr));
        let bytes = dec.as_bytes();
        let len = bytes.len().min(255);
        out.push(u8::try_from(len).unwrap_or(255));
        out.extend_from_slice(&bytes[..len]);
    }
    if nonstandard {
        out.push(0x01);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

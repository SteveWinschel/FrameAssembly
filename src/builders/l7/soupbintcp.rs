//! Nasdaq SoupBinTCP 4.0 (`soupbintcp`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq SoupBinTCP 4.0 Specification (nasdaqtrader.com).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SoupbintcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `soupbintcp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x01, 0x52];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Appends `text` space-padded or truncated to exactly `width` bytes.
fn push_fixed_ascii(out: &mut Vec<u8>, text: &str, width: usize) {
    let bytes = text.as_bytes();
    let take = bytes.len().min(width);
    out.extend_from_slice(&bytes[..take]);
    for _ in take..width {
        out.push(b' ');
    }
}

/// Builds a `soupbintcp` wire payload from `spec` and `payload_bytes`.
pub fn build_soupbintcp_payload(
    _ctx: &WireContext<'_>,
    spec: &SoupbintcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SoupbintcpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let default_type = if spec.username.is_some() || spec.password.is_some() {
        "L"
    } else if spec.rejectcode.is_some() {
        "J"
    } else if spec.session.is_some() || spec.seqnum.is_some() {
        "A"
    } else {
        "R"
    };
    let pkttype = spec
        .pkttype
        .map(dec)
        .and_then(|s| s.bytes().next())
        .unwrap_or_else(|| default_type.as_bytes()[0]);

    let mut inner = Vec::with_capacity(48);
    if let Some(data) = spec.data.as_deref() {
        inner.extend_from_slice(data);
    } else {
        match pkttype {
            b'L' => {
                push_fixed_ascii(&mut inner, &spec.username.map(dec).unwrap_or_default(), 6);
                push_fixed_ascii(&mut inner, &spec.password.map(dec).unwrap_or_default(), 10);
                push_fixed_ascii(&mut inner, &spec.session.map(dec).unwrap_or_default(), 10);
                push_fixed_ascii(&mut inner, &spec.seqnum.map(dec).unwrap_or_default(), 20);
            }
            b'A' => {
                push_fixed_ascii(&mut inner, &spec.session.map(dec).unwrap_or_default(), 10);
                push_fixed_ascii(&mut inner, &spec.seqnum.map(dec).unwrap_or_default(), 20);
            }
            b'J' => {
                let rc = spec
                    .rejectcode
                    .map(dec)
                    .and_then(|s| s.bytes().next())
                    .unwrap_or(b'A');
                inner.push(rc);
            }
            _ => {}
        }
    }

    let pktlen = spec
        .pktlen
        .unwrap_or_else(|| u16::try_from(1usize.saturating_add(inner.len())).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(3 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&pktlen.to_be_bytes());
    out.push(pkttype);
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}

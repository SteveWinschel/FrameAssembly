//! Nex Protocol (`nex`) Layer 7 wire payload builder.
//!
//! Standard: Nightfall Express (Nex) Spec (<https://nightfall.city/nex/info/specification.txt>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::NexSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nex` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x2F, 0x69, 0x6E, 0x64, 0x65, 0x78, 0x0A];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `nex` wire payload from `spec` and `payload_bytes`.
pub fn build_nex_payload(
    _ctx: &WireContext<'_>,
    spec: &NexSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NexSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if let Some(raw_body) = spec.body
        && !raw_body.is_empty()
    {
        let body = dec(raw_body);
        let mut out = Vec::with_capacity(body.len() + payload_bytes.len());
        out.extend_from_slice(body.as_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let sel = spec
        .selector
        .map(dec)
        .unwrap_or_else(|| String::from("/index"));
    let mut out = Vec::with_capacity(sel.len() + 1 + payload_bytes.len());
    out.extend_from_slice(sel.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload_bytes);
    out
}

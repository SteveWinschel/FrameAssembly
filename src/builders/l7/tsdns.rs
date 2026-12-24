//! TeamSpeak 3 DNS (TSDNS) (`tsdns`) Layer 7 wire payload builder.
//!
//! Standard: TeamSpeak 3 TSDNS Server Specification (TCP 41144).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::TsdnsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tsdns` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x76, 0x6F, 0x69, 0x63, 0x65, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F,
    0x6D, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `tsdns` wire payload from `spec` and `payload_bytes`.
pub fn build_tsdns_payload(
    _ctx: &WireContext<'_>,
    spec: &TsdnsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TsdnsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let line = if let Some(raw_resp) = spec.response
        && !raw_resp.is_empty()
    {
        dec(raw_resp)
    } else {
        spec.domain
            .map(dec)
            .unwrap_or_else(|| String::from("voice.example.com"))
    };

    let mut out = Vec::with_capacity(line.len() + 2 + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload_bytes);
    out
}

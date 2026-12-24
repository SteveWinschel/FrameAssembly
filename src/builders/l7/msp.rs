//! Message Send Protocol 2 (MSP) (`msp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1312 (<https://datatracker.ietf.org/doc/html/rfc1312>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `msp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x42, 0x61, 0x6C, 0x69, 0x63, 0x65, 0x00, 0x70, 0x74, 0x73, 0x2F, 0x30, 0x00, 0x62, 0x6F, 0x62,
    0x00, 0x70, 0x74, 0x73, 0x2F, 0x31, 0x00, 0x00, 0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `msp` wire payload from `spec` and `payload_bytes`.
pub fn build_msp_payload(
    _ctx: &WireContext<'_>,
    spec: &MspSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == MspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let rev = spec.rev.map(dec).unwrap_or_else(|| String::from("B"));
    let recipient = spec
        .recipient
        .map(dec)
        .unwrap_or_else(|| String::from("alice"));
    let reciptty = spec
        .reciptty
        .map(dec)
        .unwrap_or_else(|| String::from("pts/0"));
    let sender = spec.sender.map(dec).unwrap_or_else(|| String::from("bob"));
    let sendtty = spec
        .sendtty
        .map(dec)
        .unwrap_or_else(|| String::from("pts/1"));
    let cookie = spec.cookie.map(dec).unwrap_or_default();
    let message = spec
        .message
        .map(dec)
        .unwrap_or_else(|| String::from("Hello!"));

    let mut out = Vec::with_capacity(
        1 + recipient.len()
            + reciptty.len()
            + sender.len()
            + sendtty.len()
            + cookie.len()
            + message.len()
            + 6
            + payload_bytes.len(),
    );
    out.push(rev.as_bytes().first().copied().unwrap_or(b'B'));
    for field in [recipient, reciptty, sender, sendtty, cookie, message] {
        out.extend_from_slice(field.as_bytes());
        out.push(0);
    }
    out.extend_from_slice(payload_bytes);
    out
}

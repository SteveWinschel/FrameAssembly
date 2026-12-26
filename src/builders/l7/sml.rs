//! Smart Message Language (SML) (`sml`) Layer 7 wire payload builder.
//!
//! Standard: BSI TR-03109 / DIN EN 62056 Smart Message Language (SML v1.04).

use alloc::vec::Vec;

use crate::ast::SmlSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sml` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x1B, 0x1B, 0x1B, 0x1B, 0x01, 0x01, 0x01, 0x01, 0x76, 0x05, 0x01, 0x02, 0x03, 0x04, 0x62, 0x00,
    0x62, 0x00, 0x72, 0x63, 0x02, 0x01, 0x71, 0x01, 0x63, 0x00, 0x00, 0x00, 0x1B, 0x1B, 0x1B, 0x1B,
    0x1A, 0x00, 0x56, 0x0F,
];

/// Default SML message body bytes preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[
    0x76, 0x05, 0x01, 0x02, 0x03, 0x04, 0x62, 0x00, 0x62, 0x00, 0x72, 0x63, 0x02, 0x01, 0x71, 0x01,
    0x63, 0x00, 0x00, 0x00,
];

/// Default trailing SML OpenResponse tail after `groupno`.
const DEFAULT_TAIL: &[u8] = &[
    0x62, 0x00, 0x72, 0x63, 0x02, 0x01, 0x71, 0x01, 0x63, 0x00, 0x00, 0x00,
];

/// Builds a `sml` wire payload from `spec` and `payload_bytes`.
pub fn build_sml_payload(
    _ctx: &WireContext<'_>,
    spec: &SmlSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SmlSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let esc = spec.esc.unwrap_or(0x1B1B_1B1B);
    let version = spec.version.unwrap_or(0x0101_0101);
    let mut out = Vec::with_capacity(40 + payload_bytes.len());
    out.extend_from_slice(&esc.to_be_bytes());
    out.extend_from_slice(&version.to_be_bytes());

    if let Some(data) = spec.data.as_deref() {
        out.extend_from_slice(data);
    } else if spec.txid.is_some() || spec.groupno.is_some() {
        let tx = spec
            .txid
            .map(|raw| {
                crate::parser::unescape_string(raw)
                    .unwrap_or_else(|_| alloc::string::String::from(raw))
            })
            .unwrap_or_else(|| alloc::string::String::from("\x01\x02\x03\x04"));
        let tb = tx.as_bytes();
        out.push(0x76);
        if tb.len() <= 14 {
            out.push((tb.len() as u8) + 1);
        } else {
            let total = tb.len() + 2;
            out.push(0x80 | ((total >> 4) as u8 & 0x0F));
            out.push((total as u8) & 0x0F);
        }
        out.extend_from_slice(tb);
        out.push(0x62);
        out.push(spec.groupno.unwrap_or(0));
        out.extend_from_slice(DEFAULT_TAIL);
    } else {
        out.extend_from_slice(DEFAULT_DATA);
    }

    out.extend_from_slice(&[0x1B, 0x1B, 0x1B, 0x1B, 0x1A, 0x00]);
    let crc = spec
        .crc
        .unwrap_or_else(|| crate::builders::carriers::crc16_x25(&out));
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

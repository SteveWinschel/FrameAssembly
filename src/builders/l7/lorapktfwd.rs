//! Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) (`lorapktfwd`) Layer 7 wire payload builder.
//!
//! Standard: Semtech GWMP v2 Spec (<https://github.com/Lora-net/packet_forwarder/blob/master/PROTOCOL.TXT>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::LorapktfwdSpec;
use crate::builders::WireContext;

/// Default 8-byte gateway EUI.
pub(crate) const DEFAULT_GWEUI: &[u8; 8] = &[0xAA, 0x55, 0x5A, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Default `PUSH_DATA` JSON payload.
pub(crate) const DEFAULT_JSON: &str = "{\"stat\":{\"rxnb\":1}}";

/// Builds a `lorapktfwd` wire payload from `spec` and `payload_bytes`.
pub fn build_lorapktfwd_payload(
    _ctx: &WireContext<'_>,
    spec: &LorapktfwdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let protover = spec.protover.unwrap_or(2);
    let token = spec.token.unwrap_or(0x1234);
    let ident = spec.ident.unwrap_or(0);

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.push(protover);
    out.extend_from_slice(&token.to_be_bytes());
    out.push(ident);

    if ident != 1 && ident != 4 {
        let mut gweui = *DEFAULT_GWEUI;
        if let Some(src) = spec.gweui.as_deref() {
            let n = src.len().min(8);
            gweui[..n].copy_from_slice(&src[..n]);
        }
        out.extend_from_slice(&gweui);

        let owned_json;
        let json = if let Some(s) = spec.jsondata {
            owned_json = crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s));
            owned_json.as_str()
        } else if ident == 0 {
            DEFAULT_JSON
        } else {
            ""
        };
        out.extend_from_slice(json.as_bytes());
    }

    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

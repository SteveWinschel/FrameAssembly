//! World of Warcraft Auth Protocol (`wow`) Layer 7 wire payload builder.
//!
//! Standard: Blizzard WoW Auth/Grunt TCP 3724 (Wireshark packet-wow.c).

use alloc::vec::Vec;

use crate::ast::WowSpec;
use crate::builders::WireContext;

/// Default zero-modifier `wow` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x10, 0x00, 0x00, 0x00, 0x00];

/// Builds a `wow` wire payload from `spec` and `payload_bytes`.
pub fn build_wow_payload(_ctx: &WireContext<'_>, spec: &WowSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == WowSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(5 + data.len() + payload_bytes.len());
    out.push(spec.cmd.unwrap_or(0x10));
    out.extend_from_slice(&spec.unknown.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}

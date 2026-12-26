//! BMW High-Speed Fahrzeugzugang (HSFZ) (`hsfz`) Layer 7 wire payload builder.
//!
//! Standard: BMW HSFZ Automotive Diagnostic Transport (TCP 6801 / UDP 6811).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::HsfzSpec;
use crate::builders::WireContext;

/// Default UDS TesterPresent payload bytes (`3E 00`).
pub(crate) const DEFAULT_UDSDATA: &[u8] = &[0x3E, 0x00];

/// Builds an `hsfz` wire payload from `spec` and `payload_bytes`.
pub fn build_hsfz_payload(
    _ctx: &WireContext<'_>,
    spec: &HsfzSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ctrlword = spec.ctrlword.unwrap_or(0x0001);
    let srcaddr = spec.srcaddr.unwrap_or(0xF4);
    let targetaddr = spec.targetaddr.unwrap_or(0x10);
    let udsdata = spec.udsdata.as_deref().unwrap_or(DEFAULT_UDSDATA);
    let idstr = spec
        .idstr
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
    let id_bytes = idstr.as_deref().map_or(&[][..], str::as_bytes);
    let hsfz_len = u32::try_from(4usize.saturating_add(udsdata.len())).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(8 + udsdata.len() + id_bytes.len() + payload_bytes.len());
    out.extend_from_slice(&hsfz_len.to_be_bytes());
    out.extend_from_slice(&ctrlword.to_be_bytes());
    out.push(srcaddr);
    out.push(targetaddr);
    out.extend_from_slice(udsdata);
    if !id_bytes.is_empty() {
        out.extend_from_slice(id_bytes);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

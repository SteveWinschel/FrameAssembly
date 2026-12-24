//! SPICE Remote Desktop Protocol (`spice`) Layer 7 wire payload builder.
//!
//! Standard: SPICE Protocol Specification (spice-space.org).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::SpiceSpec;
use crate::builders::WireContext;

/// Default zero-modifier `spice` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x52, 0x45, 0x44, 0x51, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Default trailing `SpiceLinkMess` bytes (14 zero bytes in `DEFAULT_BODY`).
const DEFAULT_DATA: &[u8] = &[0u8; 14];

/// Builds a `spice` wire payload from `spec` and `payload_bytes`.
pub fn build_spice_payload(
    _ctx: &WireContext<'_>,
    spec: &SpiceSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SpiceSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_magic = spec.magic.unwrap_or("REDQ");
    let magic_dec =
        crate::parser::unescape_string(raw_magic).unwrap_or_else(|_| String::from(raw_magic));
    let mut magic = [0u8; 4];
    let mb = magic_dec.as_bytes();
    let mn = mb.len().min(4);
    magic[..mn].copy_from_slice(&mb[..mn]);

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let msgsize = spec.msgsize.unwrap_or_else(|| {
        if data == DEFAULT_DATA {
            16
        } else {
            u32::try_from(6usize.saturating_add(data.len())).unwrap_or(u32::MAX)
        }
    });

    let mut out = Vec::with_capacity(22 + data.len() + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&spec.majorver.unwrap_or(2).to_le_bytes());
    out.extend_from_slice(&spec.minorver.unwrap_or(2).to_le_bytes());
    out.extend_from_slice(&msgsize.to_le_bytes());
    out.extend_from_slice(&spec.connid.unwrap_or(0).to_le_bytes());
    out.push(spec.channeltype.unwrap_or(1));
    out.push(spec.channelid.unwrap_or(0));
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}

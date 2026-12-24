//! COVESA vSomeIP Internal Routing IPC (`vsomeip`) Layer 7 wire payload builder.
//!
//! Standard: COVESA vSomeIP Routing Protocol (github.com/COVESA/vsomeip).

use alloc::vec::Vec;

use crate::ast::VsomeipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vsomeip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x67, 0x37, 0x6D, 0x07, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x6D, 0x37,
    0x67,
];

/// Default vSomeIP frame start cookie (`0x67376D07`).
const DEFAULT_START: u32 = 0x6737_6D07;
/// Default vSomeIP frame end cookie (`0x076D3767`).
const DEFAULT_END: u32 = 0x076D_3767;
/// Default vSomeIP command body (1 zero byte).
const DEFAULT_DATA: &[u8] = &[0x00];

/// Builds a `vsomeip` wire payload from `spec` and `payload_bytes`.
pub fn build_vsomeip_payload(
    _ctx: &WireContext<'_>,
    spec: &VsomeipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == VsomeipSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let default_size = if data == DEFAULT_DATA {
        0u32
    } else {
        u32::try_from(data.len()).unwrap_or(u32::MAX)
    };
    let mut out = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.magicstart.unwrap_or(DEFAULT_START).to_be_bytes());
    out.push(spec.command.unwrap_or(0));
    out.push(spec.version.unwrap_or(1));
    out.extend_from_slice(&spec.client.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.size.unwrap_or(default_size).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&spec.magicend.unwrap_or(DEFAULT_END).to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

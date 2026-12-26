//! VMware ESXi Heartbeat (`vmwarehb`) Layer 7 wire payload builder.
//!
//! Standard: VMware vSphere/ESXi Heartbeat UDP 902 (Wireshark packet-vmware-hb.c).

use alloc::vec::Vec;

use crate::ast::VmwarehbSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vmwarehb` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 4-byte zero host key preserved in `DEFAULT_BODY`.
const DEFAULT_HOSTKEY: &[u8] = &[0u8; 4];

/// Builds a `vmwarehb` wire payload from `spec` and `payload_bytes`.
pub fn build_vmwarehb_payload(
    _ctx: &WireContext<'_>,
    spec: &VmwarehbSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == VmwarehbSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let hostkey = spec.hostkey.as_deref().unwrap_or(DEFAULT_HOSTKEY);
    let mut out = Vec::with_capacity(28 + hostkey.len() + payload_bytes.len());
    out.extend_from_slice(&spec.magic.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.buildnum.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.serverid.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(hostkey);
    out.extend_from_slice(&spec.changegen.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.specgen.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.bundlever.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.hbcounter.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

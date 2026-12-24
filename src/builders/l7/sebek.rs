//! Sebek Honeynet Telemetry Protocol (`sebek`) wire payload builder.
//!
//! Standard: Honeynet Project Sebek v2/v3 (UDP 1101).

use alloc::vec::Vec;

use crate::ast::SebekSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sebek` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xde, 0xca, 0xfb, 0xad, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x65, 0x53, 0xf1, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x62, 0x61, 0x73, 0x68, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x74, 0x65, 0x73, 0x74,
];

/// Builds a `sebek` wire payload from `spec` and `payload_bytes`.
pub fn build_sebek_payload(
    _ctx: &WireContext<'_>,
    spec: &SebekSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SebekSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.unwrap_or("test").as_bytes();
    let mut comm = [0u8; 12];
    let cb = spec.comm.unwrap_or("bash").as_bytes();
    let n = cb.len().min(12);
    comm[..n].copy_from_slice(&cb[..n]);

    let mut out = Vec::with_capacity(56 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.magic.unwrap_or(0xdeca_fbad).to_be_bytes());
    out.extend_from_slice(&spec.sbkver.unwrap_or(3).to_be_bytes());
    out.extend_from_slice(&spec.sbktype.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.counter.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.timesec.unwrap_or(1_700_000_000).to_be_bytes());
    out.extend_from_slice(&spec.timeusec.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.parentpid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.pid.unwrap_or(100).to_be_bytes());
    out.extend_from_slice(&spec.uid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.fd.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.inode.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&comm);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}

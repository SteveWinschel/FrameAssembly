//! Andrew File System (AFS over Rx) (`afs`) wire payload builder.
//!
//! Standard: OpenAFS / Transarc AFS-3 RPC Specification (UDP 7000-7009, 7021).

use alloc::vec::Vec;

use crate::ast::AfsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `afs` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x65, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x01, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x01, 0xf7,
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `afs` wire payload from `spec` and `payload_bytes`.
pub fn build_afs_payload(_ctx: &WireContext<'_>, spec: &AfsSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == AfsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let argshex = spec.argshex.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(40 + argshex.len() + payload_bytes.len());
    out.extend_from_slice(&spec.epoch.unwrap_or(1_694_498_817).to_be_bytes());
    out.extend_from_slice(&spec.cid.unwrap_or(4).to_be_bytes());
    out.extend_from_slice(&spec.callnum.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.rxseq.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.serial.unwrap_or(1).to_be_bytes());
    out.push(1);
    out.push(spec.rxflags.unwrap_or(5));
    out.push(0);
    out.push(spec.secindex.unwrap_or(0));
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&spec.serviceid.unwrap_or(52).to_be_bytes());
    out.extend_from_slice(&spec.opcode.unwrap_or(503).to_be_bytes());
    out.extend_from_slice(&spec.volid.unwrap_or(536_870_912).to_be_bytes());
    out.extend_from_slice(&spec.voltype.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(argshex);
    out.extend_from_slice(payload_bytes);
    out
}

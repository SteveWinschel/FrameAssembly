//! AFS/Rx RPC Protocol (`rx`) wire payload builder.
//!
//! Standard: Transarc/OpenAFS Rx RPC Specification (IANA UDP 7000-7009, 7021).

use alloc::vec::Vec;

use crate::ast::RxSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rx` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
];

/// Builds an `rx` wire payload from `spec` and `payload_bytes`.
pub fn build_rx_payload(_ctx: &WireContext<'_>, spec: &RxSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == RxSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let rxtype = spec.rxtype.unwrap_or(4);
    let serial = spec.serial.unwrap_or(1);
    let abortcode = spec.abortcode.unwrap_or(0);
    let mut out = Vec::with_capacity(46 + payload_bytes.len());
    out.extend_from_slice(&spec.epoch.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.cid.unwrap_or(4).to_be_bytes());
    out.extend_from_slice(&spec.callnum.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.rxseq.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&serial.to_be_bytes());
    out.push(rxtype);
    out.push(spec.rxflags.unwrap_or(0));
    out.push(spec.userstatus.unwrap_or(0));
    out.push(spec.secindex.unwrap_or(0));
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&spec.serviceid.unwrap_or(0).to_be_bytes());

    if rxtype == 4 {
        out.extend_from_slice(&spec.bufspace.unwrap_or(10).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&serial.to_be_bytes());
        out.push(spec.reason.unwrap_or(1));
        out.push(0);
    } else if rxtype == 6 || abortcode != 0 {
        out.extend_from_slice(&abortcode.to_be_bytes());
    }
    out.extend_from_slice(payload_bytes);
    out
}

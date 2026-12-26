//! UDP-based Data Transfer (UDT v4) (`udt`) Layer 7 wire payload builder.
//!
//! Standard: UDT Protocol Specification (draft-gg-udt-03).

use alloc::vec::Vec;

use crate::ast::UdtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `udt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 48-byte zero UDT v4 handshake payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 48];

/// Builds a `udt` wire payload from `spec` and `payload_bytes`.
pub fn build_udt_payload(_ctx: &WireContext<'_>, spec: &UdtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == UdtSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let is_ctrl = spec
        .iscontrol
        .unwrap_or(spec.seqno.is_none() && spec.msgno.is_none());
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    if is_ctrl {
        let w0 = 0x8000u16 | (spec.r#type.unwrap_or(0) & 0x7FFF);
        out.extend_from_slice(&w0.to_be_bytes());
        out.extend_from_slice(&0x0001u16.to_be_bytes()); // ext_type preserved from DEFAULT_BODY
        out.extend_from_slice(&spec.addinfo.unwrap_or(0).to_be_bytes());
    } else {
        let seq = spec.seqno.unwrap_or(0) & 0x7FFF_FFFF;
        let msg = spec.msgno.unwrap_or(0) & 0x1FFF_FFFF;
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&msg.to_be_bytes());
    }
    out.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.dstsockid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}

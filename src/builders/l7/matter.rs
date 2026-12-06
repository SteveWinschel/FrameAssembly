//! Matter Smart Home Protocol (Unencrypted Secure Channel / MRP) wire payload builder.
//!
//! This module serializes [`MatterSpec`] into little-endian unencrypted Matter Message Framing
//! and Message Reliability Protocol (MRP) headers targeting UDP or TCP port `5540`. It emits
//! valid Matter TLV payloads for `PBKDFParamRequest` (`0x20`, zero-arg default),
//! `PBKDFParamResponse` (`0x21`), and `PASE_Pake1` (`0x22`), or compact MRP standalone acks
//! (`0x10`) with optional 64-bit `srcnodeid`.

use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Builds an unencrypted Matter Secure Channel / MRP payload from `spec` and `payload_bytes`.
pub fn build_matter_payload(
    _ctx: &WireContext,
    spec: &MatterSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let exchange_id = spec.exchange_id.unwrap_or(1);
    let msg_counter = spec.msg_counter.unwrap_or(1);
    let msg_flags: u8 = if spec.src_node_id.is_some() {
        0x04
    } else {
        0x00
    };

    let mut out = Vec::with_capacity(72);
    out.push(msg_flags);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(0x00);
    out.extend_from_slice(&msg_counter.to_le_bytes());
    if let Some(node_id) = spec.src_node_id {
        out.extend_from_slice(&node_id.to_le_bytes());
    }

    if spec.is_mrp_ack {
        out.push(0x02);
        out.push(0x10);
        out.extend_from_slice(&exchange_id.to_le_bytes());
        out.extend_from_slice(&0x0000u16.to_le_bytes());
        out.extend_from_slice(&msg_counter.to_le_bytes());
    } else if spec.is_pbkdf_param_resp {
        out.push(0x04);
        out.push(0x21);
        out.extend_from_slice(&exchange_id.to_le_bytes());
        out.extend_from_slice(&0x0000u16.to_le_bytes());
        out.extend_from_slice(&[0x15, 0x30, 0x01, 32]);
        out.resize(out.len() + 32, 0x02);
        out.extend_from_slice(&[0x30, 0x02, 32]);
        out.resize(out.len() + 32, 0x03);
        out.extend_from_slice(&[0x25, 0x03, 0x02, 0x00, 0x18]);
    } else if spec.is_pase_pake1 {
        out.push(0x05);
        out.push(0x22);
        out.extend_from_slice(&exchange_id.to_le_bytes());
        out.extend_from_slice(&0x0000u16.to_le_bytes());
        out.extend_from_slice(&[0x15, 0x30, 0x01, 65, 0x04]);
        out.resize(out.len() + 64, 0x02);
        out.push(0x18);
    } else {
        let _ = spec.is_pbkdf_param_req;
        out.push(0x05);
        out.push(0x20);
        out.extend_from_slice(&exchange_id.to_le_bytes());
        out.extend_from_slice(&0x0000u16.to_le_bytes());
        out.extend_from_slice(&[0x15, 0x30, 0x01, 32]);
        out.resize(out.len() + 32, 0x01);
        out.extend_from_slice(&[0x25, 0x02, 0x01, 0x00, 0x24, 0x03, 0x00, 0x28, 0x04, 0x18]);
    }

    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

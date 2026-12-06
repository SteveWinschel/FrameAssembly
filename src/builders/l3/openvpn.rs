//! OpenVPN wire protocol Layer 3/4 packet builder.
//!
//! Serializes an [`OpenvpnSpec`] into an OpenVPN control or data-channel packet carried over UDP
//! port `1194` by default or over TCP port `1194` (with a 2-byte big-endian length prefix) when
//! `transport tcp` is configured. Encodes the `(opcode << 3) | key_id` header byte followed by
//! session identifiers, packet IDs, peer IDs (`datav2`), and payload bytes.

use crate::ast::*;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds an OpenVPN wire payload over UDP or TCP (`transport tcp`) and returns `(bytes, 1194)`.
pub fn build_openvpn_payload(
    ctx: &WireContext,
    spec: &OpenvpnSpec,
    payload: &[u8],
) -> (Vec<u8>, u16) {
    let msg = spec.msg_type.unwrap_or("hardresetclientv2");
    let opcode = match msg {
        "controlv1" => 4_u8,
        "ackv1" => 5_u8,
        "datav1" => 6_u8,
        "hardresetserverv2" => 8_u8,
        "datav2" => 9_u8,
        _ => 7_u8, // P_CONTROL_HARD_RESET_CLIENT_V2
    };
    let key_id = spec.key_id.unwrap_or(0) & 0x07;
    let first_byte = (opcode << 3) | key_id;
    let session_id = spec.session_id.unwrap_or(1);
    let pkt_id = spec.pkt_id.unwrap_or(1);
    let peer_id = spec.peer_id.unwrap_or(1) & 0x00FF_FFFF;

    let mut ovpn = Vec::with_capacity(32 + payload.len());
    ovpn.push(first_byte);
    match opcode {
        5 => {
            // P_ACK_V1
            ovpn.extend_from_slice(&session_id.to_be_bytes());
            ovpn.push(1); // ACK packet-id array length = 1
            ovpn.extend_from_slice(&pkt_id.to_be_bytes());
            ovpn.extend_from_slice(&session_id.to_be_bytes());
        }
        6 => {
            // P_DATA_V1
            ovpn.extend_from_slice(&pkt_id.to_be_bytes());
            if payload.is_empty() {
                ovpn.extend_from_slice(&[0u8; 16]);
            } else {
                ovpn.extend_from_slice(payload);
            }
        }
        9 => {
            // P_DATA_V2 (24-bit peer-id + 32-bit packet-id + encrypted payload)
            ovpn.push(((peer_id >> 16) & 0xFF) as u8);
            ovpn.push(((peer_id >> 8) & 0xFF) as u8);
            ovpn.push((peer_id & 0xFF) as u8);
            ovpn.extend_from_slice(&pkt_id.to_be_bytes());
            if payload.is_empty() {
                ovpn.extend_from_slice(&[0u8; 16]);
            } else {
                ovpn.extend_from_slice(payload);
            }
        }
        _ => {
            // P_CONTROL_HARD_RESET_CLIENT_V2 (7), SERVER_V2 (8), P_CONTROL_V1 (4)
            ovpn.extend_from_slice(&session_id.to_be_bytes());
            ovpn.push(0); // ACK packet-id array length = 0
            ovpn.extend_from_slice(&pkt_id.to_be_bytes());
            if !payload.is_empty() {
                ovpn.extend_from_slice(payload);
            }
        }
    }

    if ctx.transport == Some(TransportProto::Tcp) {
        let mut framed = Vec::with_capacity(2 + ovpn.len());
        framed.extend_from_slice(&(ovpn.len() as u16).to_be_bytes());
        framed.extend_from_slice(&ovpn);
        (framed, 1194)
    } else {
        (ovpn, 1194)
    }
}

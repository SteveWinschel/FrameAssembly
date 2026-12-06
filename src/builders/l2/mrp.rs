//! Media Redundancy Protocol (MRP, IEC 62439-2) Layer 2 wire frame builder.
//!
//! Synthesizes IEC 62439-2 / PROFINET Media Redundancy Protocol (`mrp`) ring control frames over
//! Ethernet II (`EtherType = 0x88E3`) addressed by default to the IEC MRP ring multicast MAC
//! `01:15:4E:00:00:01`. Encodes `MRP_Version = 1`, the selected ring TLV (`MRP_Test` `0x02`
//! default, `MRP_TopologyChange` `0x03`, `MRP_LinkDown` `0x04`, or `MRP_LinkUp` `0x05`),
//! `MRP_Common` (`0x01`) carrying `seqid` and Domain UUID, and the terminating `MRP_End` (`0x00`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b mrp [test|topologychange|linkdown|linkup] [prio <u16>] [sa <mac>] [portrole <u16>] [ringstate <u16>] [seqid <u16>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Builds an IEC 62439-2 Media Redundancy Protocol PDU payload (excluding Ethernet II header).
pub fn build_mrp_payload(ctx: &WireContext, spec: &MrpSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let msg_norm = spec
        .msg_type
        .unwrap_or("test")
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "");
    let prio = spec.prio.unwrap_or(0x8000);
    let sa = spec.sa.unwrap_or(ctx.src_mac);
    let port_role = spec.port_role.unwrap_or(0x0000);
    let ring_state = spec.ring_state.unwrap_or(0x0001);
    let seq_id = spec.seq_id.unwrap_or(1);

    let mut out = Vec::with_capacity(48 + payload.len());
    out.extend_from_slice(&1_u16.to_be_bytes()); // MRP_Version = 1

    match msg_norm.as_str() {
        "topologychange" => {
            out.push(0x03);
            out.push(10);
            out.extend_from_slice(&prio.to_be_bytes());
            out.extend_from_slice(&sa);
            out.extend_from_slice(&20_u16.to_be_bytes()); // MRP_Interval (20 ms)
        }
        "linkdown" | "linkup" => {
            let tlv_type = if msg_norm == "linkdown" { 0x04 } else { 0x05 };
            out.push(tlv_type);
            out.push(14);
            out.extend_from_slice(&sa);
            out.extend_from_slice(&port_role.to_be_bytes());
            out.extend_from_slice(&20_u16.to_be_bytes()); // MRP_Interval (20 ms)
            out.extend_from_slice(&1_u16.to_be_bytes()); // MRP_Blocked
            out.extend_from_slice(&0_u16.to_be_bytes()); // 2-byte TLV alignment padding
        }
        _ => {
            out.push(0x02);
            out.push(18);
            out.extend_from_slice(&prio.to_be_bytes());
            out.extend_from_slice(&sa);
            out.extend_from_slice(&port_role.to_be_bytes());
            out.extend_from_slice(&ring_state.to_be_bytes());
            out.extend_from_slice(&1_u16.to_be_bytes()); // MRP_Transition
            out.extend_from_slice(&0_u32.to_be_bytes()); // MRP_TimeStamp
        }
    }

    // MRP_Common TLV (Type = 0x01, Length = 18) carrying SequenceID + 16B DomainUUID
    out.push(0x01);
    out.push(18);
    out.extend_from_slice(&seq_id.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);

    // MRP_End TLV (Type = 0x00, Length = 0)
    out.push(0x00);
    out.push(0x00);

    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II MRP wire frame (`EtherType = 0x88E3`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_mrp_frame(
    ctx: &WireContext,
    spec: &MrpSpec<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_mrp_payload(ctx, spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x15, 0x4E, 0x00, 0x00, 0x01]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88E3,
        &pdu,
    ))
}

//! FCoE Initialization Protocol (FIP, T11 FC-BB-5) Layer 2 wire builder.
//!
//! Synthesizes T11 FC-BB-5 FCoE Initialization Protocol (`fip`, `EtherType = 0x8914`) frames
//! addressed by default to the FIP All-FCF/All-ENode multicast MAC `01:10:18:01:00:01`. Encodes
//! the 10-byte FIP header (Version `1`, Opcode, Subcode, Descriptor List Length in 32-bit words,
//! Flags) followed by TLV Descriptors for VLAN Request (`vlanreq`), VLAN Reply (`vlanrep`),
//! Discovery Solicitation (`sol`), Discovery Advertisement (`adv`), and Virtual Link FLOGI
//! (`flogi`) including MAC Address (`fcfmac`) and FCoE VLAN (`vlanid`) descriptors.
//!
//! Canonical `.frasm` syntax:
//! `a -> b fip [vlanreq | vlanrep | sol | adv | flogi] [fcfmac <mac>] [vlanid <u16>]`

use alloc::vec::Vec;

use crate::ast::FipSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;

/// Default FIP All-FCF/All-ENode multicast MAC address (`01:10:18:01:00:01`).
const FIP_MCAST_MAC: [u8; 6] = [0x01, 0x10, 0x18, 0x01, 0x00, 0x01];

/// Appends a 2-word (8-byte) FIP MAC Address Descriptor (`Type = 2`).
fn push_mac_desc(descs: &mut Vec<u8>, mac: [u8; 6]) {
    descs.push(2);
    descs.push(2);
    descs.extend_from_slice(&mac);
}

/// Appends a 1-word (4-byte) FIP VLAN Descriptor (`Type = 14`).
fn push_vlan_desc(descs: &mut Vec<u8>, vlan_id: u16) {
    descs.push(14);
    descs.push(1);
    descs.extend_from_slice(&(vlan_id & 0x0FFF).to_be_bytes());
}

/// Builds a T11 FC-BB-5 FIP payload (`EtherType = 0x8914`).
pub fn build_fip_payload(ctx: &WireContext, spec: &FipSpec, payload: &[u8]) -> Vec<u8> {
    let mode = spec.msg_type.unwrap_or("vlanreq");
    let fcf_mac = spec.fcf_mac.unwrap_or(ctx.src_mac);

    let (opcode, subcode): (u16, u8) = match mode {
        "vlanrep" => (0x0004, 0x02),
        "sol" => (0x0001, 0x01),
        "adv" => (0x0001, 0x02),
        "flogi" => (0x0002, 0x01),
        _ => (0x0004, 0x01),
    };

    let mut descs = Vec::with_capacity(168);
    match (opcode, subcode) {
        (0x0004, 0x02) => {
            push_mac_desc(&mut descs, fcf_mac);
            push_vlan_desc(&mut descs, spec.vlan_id.unwrap_or(100));
        }
        (0x0001, 0x01) => {
            push_mac_desc(&mut descs, fcf_mac);
            // Switch/Node Name Identifier Descriptor (Type = 4, 3 words = 12 bytes).
            descs.extend_from_slice(&[4, 3, 0, 0, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
            // Max FCoE Frame Size Descriptor (Type = 6, 1 word = 4 bytes).
            descs.extend_from_slice(&[6, 1]);
            descs.extend_from_slice(&2158_u16.to_be_bytes());
            if let Some(vid) = spec.vlan_id {
                push_vlan_desc(&mut descs, vid);
            }
        }
        (0x0001, 0x02) => {
            // Priority Descriptor (Type = 1, 1 word = 4 bytes).
            descs.extend_from_slice(&[1, 1, 0x00, 128]);
            push_mac_desc(&mut descs, fcf_mac);
            // Switch Name Identifier Descriptor (Type = 4, 3 words).
            descs.extend_from_slice(&[4, 3, 0, 0, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
            // FC-MAP Descriptor (Type = 3, 2 words).
            descs.extend_from_slice(&[3, 2, 0, 0, 0, 0x0E, 0xFC, 0x00]);
            // Max FCoE Frame Size Descriptor (Type = 6, 1 word).
            descs.extend_from_slice(&[6, 1]);
            descs.extend_from_slice(&2158_u16.to_be_bytes());
            if let Some(vid) = spec.vlan_id {
                push_vlan_desc(&mut descs, vid);
            }
        }
        (0x0002, 0x01) => {
            // FIP FLOGI Request Descriptor (Type = 7, 36 words = 144B: 4B desc + 24B FC hdr + 116B FLOGI ELS).
            descs.extend_from_slice(&[7, 36, 0x00, 0x00]);
            // 24-byte FC Header (R_CTL=0x22, D_ID=0xFFFFFE FLOGI, S_ID=0x000000, TYPE=0x01).
            descs.extend_from_slice(&[
                0x22, 0xFF, 0xFF, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x01, 0x29, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x12, 0x34, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
            ]);
            // 116-byte ELS FLOGI Payload (Command Code = 0x04 FLOGI).
            descs.push(0x04);
            descs.resize(descs.len() + 115, 0x00);
            push_mac_desc(&mut descs, fcf_mac);
            if let Some(vid) = spec.vlan_id {
                push_vlan_desc(&mut descs, vid);
            }
        }
        _ => {
            push_mac_desc(&mut descs, fcf_mac);
            if let Some(vid) = spec.vlan_id {
                push_vlan_desc(&mut descs, vid);
            }
        }
    }

    let desc_words = (descs.len() / 4) as u16;
    let mut out = Vec::with_capacity(10 + descs.len() + payload.len());
    out.push(0x10); // FIP Version = 1 (upper 4 bits)
    out.push(0x00);
    out.extend_from_slice(&opcode.to_be_bytes());
    out.push(0x00);
    out.push(subcode);
    out.extend_from_slice(&desc_words.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes()); // Flags
    out.extend_from_slice(&descs);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete Ethernet II T11 FC-BB-5 FIP frame (`EtherType = 0x8914`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing fails.
pub fn build_fip_frame(
    ctx: &WireContext,
    spec: &FipSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_fip_payload(ctx, spec, payload);
    let dst_mac = ctx.l2.dst_mac.unwrap_or(FIP_MCAST_MAC);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8914,
        &pdu,
    ))
}

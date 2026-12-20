//! IEEE 802.1ag Connectivity Fault Management and ITU-T Y.1731 / G.8032 Layer 2 wire builder.
//!
//! Synthesizes [`CfmSpec`] frames over Ethernet II (`EtherType = 0x8902`), defaulting to
//! multicast destination `01:80:C2:00:00:30` unless overridden by an explicit `dstmac` modifier.
//! Encodes the 4-byte Common CFM Header (`mdlevel` in bits `7..5`, `version = 0`, 8-bit `opcode`,
//! `flags`, and `First TLV Offset`) followed by opcode-specific fields (`ccm`, `lbm`, `lbr`,
//! `ltm`, `ltr`, `dmm`, `dmr`, or G.8032 `raps`) terminated by the End TLV (`0x00`).

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Builds an IEEE 802.1ag / ITU-T Y.1731 CFM PDU payload (excluding Ethernet II header).
pub fn build_cfm_payload(ctx: &WireContext, spec: &CfmSpec, payload: &[u8]) -> Vec<u8> {
    let md_level = (spec.md_level.unwrap_or(0) & 0x07) << 5;
    let opcode_name = spec.msg_type.unwrap_or("ccm");
    let seq = spec.seq_num.unwrap_or(1);
    let mep_id = spec.mep_id.unwrap_or(1);
    let maid = spec.maid.unwrap_or("MAID1");

    let mut out = Vec::with_capacity(80 + payload.len());
    match opcode_name {
        "lbm" | "lbr" => {
            let opcode = if opcode_name == "lbr" { 2_u8 } else { 3_u8 };
            out.extend_from_slice(&[md_level, opcode, 0x00, 4]);
            out.extend_from_slice(&seq.to_be_bytes());
        }
        "ltm" => {
            out.extend_from_slice(&[md_level, 5, 0x80, 17]);
            out.extend_from_slice(&seq.to_be_bytes());
            out.push(64); // Linktrace TTL
            out.extend_from_slice(&ctx.src_mac);
            out.extend_from_slice(
                &ctx.l2
                    .dst_mac
                    .unwrap_or([0x01, 0x80, 0xC2, 0x00, 0x00, 0x30]),
            );
        }
        "ltr" => {
            out.extend_from_slice(&[md_level, 4, 0x00, 6]);
            out.extend_from_slice(&seq.to_be_bytes());
            out.push(63); // Reply TTL
            out.push(1); // Relay Action: RlyHit
        }
        "dmm" | "dmr" => {
            let opcode = if opcode_name == "dmr" { 46_u8 } else { 47_u8 };
            out.extend_from_slice(&[md_level, opcode, 0x00, 32]);
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(&[0u8; 28]);
        }
        "raps" => {
            out.extend_from_slice(&[md_level, 40, 0x00, 32]);
            out.extend_from_slice(&[0x00, 0x00]); // R-APS State / Status
            out.extend_from_slice(&ctx.src_mac); // R-APS Node ID
            out.extend_from_slice(&[0u8; 24]);
        }
        _ => {
            // Default 75-byte CCM PDU with End TLV 0x00.
            out.extend_from_slice(&[md_level, 1, 0x04, 70]);
            out.extend_from_slice(&seq.to_be_bytes());
            out.extend_from_slice(&mep_id.to_be_bytes());
            let mut maid_buf = [0u8; 48];
            let maid_bytes = maid.as_bytes();
            let copy_len = maid_bytes.len().min(45);
            maid_buf[0] = 1; // MD Name Format: No MD Name present
            maid_buf[1] = 2; // Short MA Name Format: Character String
            maid_buf[2] = copy_len as u8;
            maid_buf[3..3 + copy_len].copy_from_slice(&maid_bytes[..copy_len]);
            out.extend_from_slice(&maid_buf);
            out.extend_from_slice(&[0u8; 16]); // Y.1731 TxFCf/RxFCb/TxFCb/Reserved
        }
    }

    // End TLV `0x00` marks the end of CFM TLVs at First TLV Offset.
    out.push(0x00);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II CFM OAM frame (`EtherType = 0x8902`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 encapsulation fails.
pub fn build_cfm_frame(
    ctx: &WireContext,
    spec: &CfmSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_cfm_payload(ctx, spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x80, 0xC2, 0x00, 0x00, 0x30]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8902,
        &pdu,
    ))
}

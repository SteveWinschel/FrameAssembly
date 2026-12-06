//! Fibre Channel over Ethernet (FCoE, T11 FC-BB-5) Layer 2 wire builder.
//!
//! Synthesizes T11 FC-BB-5 Fibre Channel over Ethernet (`fcoe`, `EtherType = 0x8906`) frames.
//! Constructs the 14-byte FCoE encapsulation header (`Version = 0`, 13 reserved octets, `sof`
//! byte defaulting to `0x2E` `SOFi3`), the 24-byte Fibre Channel frame header (`did`, `sid`,
//! `TYPE = 0x01`, `oxid`, `RX_ID = 0xFFFF`, `Fill Bytes`), 4-byte-aligned FC payload (minimum
//! 4 bytes), little-endian IEEE 802.3 CRC-32 computed over the FC header plus payload, and the
//! 4-byte FCoE trailer (`eof` byte defaulting to `0x42` `EOFt` plus 3 reserved octets).
//!
//! Canonical `.frasm` syntax:
//! `a -> b fcoe [sof <u8>] [eof <u8>] [did <u32>] [sid <u32>] [oxid <u16>]`

use alloc::vec::Vec;

use crate::ast::FcoeSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::{build_ethernet_and_l2, ieee8023_crc32};

/// Builds a T11 FC-BB-5 FCoE payload (14B FCoE hdr + 24B FC hdr + FC data + LE CRC32 + 4B EOF).
pub fn build_fcoe_payload(_ctx: &WireContext, spec: &FcoeSpec, payload: &[u8]) -> Vec<u8> {
    let sof = spec.sof.unwrap_or(0x2E);
    let eof = spec.eof.unwrap_or(0x42);
    let did = spec.d_id.unwrap_or(0x010101) & 0x00FF_FFFF;
    let sid = spec.s_id.unwrap_or(0x020202) & 0x00FF_FFFF;
    let oxid = spec.ox_id.unwrap_or(0x1234);

    let did_bytes = did.to_be_bytes();
    let sid_bytes = sid.to_be_bytes();

    let fill_len = if payload.is_empty() {
        0usize
    } else {
        (4 - (payload.len() % 4)) % 4
    };
    let fc_payload_len = if payload.is_empty() {
        4usize
    } else {
        payload.len() + fill_len
    };

    let mut fc_frame = Vec::with_capacity(24 + fc_payload_len);
    // 24-byte Fibre Channel Frame Header: R_CTL=0x22, D_ID(3), CS_CTL=0x00, S_ID(3), TYPE=0x01.
    fc_frame.push(0x22);
    fc_frame.extend_from_slice(&did_bytes[1..4]);
    fc_frame.push(0x00);
    fc_frame.extend_from_slice(&sid_bytes[1..4]);
    fc_frame.push(0x01); // TYPE: Basic/Extended Link Services
    // F_CTL (3B): ExgFst | SeqLst | TSI in byte 0, Fill Bytes count in low 2 bits of byte 2.
    fc_frame.extend_from_slice(&[0x29, 0x00, fill_len as u8]);
    fc_frame.push(0x00); // SEQ_ID
    fc_frame.push(0x00); // DF_CTL
    fc_frame.extend_from_slice(&0_u16.to_be_bytes()); // SEQ_CNT
    fc_frame.extend_from_slice(&oxid.to_be_bytes()); // OX_ID
    fc_frame.extend_from_slice(&0xFFFF_u16.to_be_bytes()); // RX_ID
    fc_frame.extend_from_slice(&0_u32.to_be_bytes()); // Parameter

    if payload.is_empty() {
        fc_frame.extend_from_slice(&[0u8; 4]);
    } else {
        fc_frame.extend_from_slice(payload);
        fc_frame.resize(fc_frame.len() + fill_len, 0x00);
    }

    let crc = ieee8023_crc32(&fc_frame);

    let mut out = Vec::with_capacity(14 + fc_frame.len() + 8);
    // 14-byte FCoE header: Version = 0, 12 reserved bytes, SOF delimiter.
    out.extend_from_slice(&[0u8; 13]);
    out.push(sof);
    out.extend_from_slice(&fc_frame);
    // FC CRC-32 transmitted little-endian in FCoE, followed by EOF + 3 reserved bytes.
    out.extend_from_slice(&crc.to_le_bytes());
    out.push(eof);
    out.extend_from_slice(&[0u8; 3]);
    out
}

/// Builds a complete Ethernet II T11 FC-BB-5 FCoE frame (`EtherType = 0x8906`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing fails.
pub fn build_fcoe_frame(
    ctx: &WireContext,
    spec: &FcoeSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_fcoe_payload(ctx, spec, payload);
    let did = (spec.d_id.unwrap_or(0x010101) & 0x00FF_FFFF).to_be_bytes();
    let default_dst = [0x0E, 0xFC, 0x00, did[1], did[2], did[3]];
    let dst_mac = ctx.l2.dst_mac.unwrap_or(default_dst);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8906,
        &pdu,
    ))
}

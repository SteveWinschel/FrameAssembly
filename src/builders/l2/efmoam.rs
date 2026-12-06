//! IEEE 802.3ah / Clause 57 Ethernet in the First Mile OAM (`efmoam`) Layer 2 wire builder.
//!
//! Synthesizes IEEE 802.3 Clause 57 Slow Protocols Ethernet OAM (`efmoam`, `EtherType = 0x8809`,
//! `Subtype = 0x03`) frames addressed by default to the Slow Protocols multicast MAC
//! `01:80:C2:00:00:02`. Emits the 4-byte Slow Protocols OAMPDU header (`subtype = 0x03`, `flags`,
//! `code`), opcode-specific TLVs or bodies (`info`, `event`, `varreq`, `varresp`, `loopback`),
//! and minimum 42-byte post-header padding (46-byte minimum Ethernet L2 payload).
//!
//! Canonical `.frasm` syntax:
//! `a -> b efmoam [info | event | varreq | varresp | loopback] [flags <u16>] [revision <u16>]`

use alloc::vec::Vec;

use crate::ast::EfmoamSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;

/// IEEE 802.3 Slow Protocols multicast MAC address (`01:80:C2:00:00:02`).
const EFMOAM_MCAST_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x02];

/// Builds an IEEE 802.3ah EFM OAM Slow Protocols payload (`Subtype = 0x03`, padded to 46 bytes min).
pub fn build_efmoam_payload(_ctx: &WireContext, spec: &EfmoamSpec, payload: &[u8]) -> Vec<u8> {
    let flags = spec.flags.unwrap_or(0x0050);
    let rev = spec.revision.unwrap_or(1);
    let mode = spec.code.unwrap_or("info");

    let code_byte: u8 = match mode {
        "event" => 0x01,
        "varreq" => 0x02,
        "varresp" => 0x03,
        "loopback" => 0x04,
        _ => 0x00,
    };

    let mut out = Vec::with_capacity(46 + payload.len());
    out.push(0x03); // Slow Protocols Subtype: OAM
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(code_byte);

    match code_byte {
        0x01 => {
            // Event Notification: Sequence Number (`u16`) + End TLV (`0x00`).
            out.extend_from_slice(&rev.to_be_bytes());
            out.push(0x00);
        }
        0x02 => {
            // Variable Request: Branch (`0x07`), Leaf (`u16`), End Descriptor (`0x00`).
            out.push(0x07);
            out.push(0x01);
            out.extend_from_slice(&rev.to_be_bytes());
            out.push(0x00);
        }
        0x03 => {
            // Variable Response: Branch (`0x07`), Leaf (`u16`), Width (`0x01`), End (`0x00`).
            out.push(0x07);
            out.push(0x01);
            out.extend_from_slice(&rev.to_be_bytes());
            out.push(0x01);
            out.push(0x00);
        }
        0x04 => {
            // Loopback Control: 0x01 = Enable OAM Remote Loopback.
            out.push(0x01);
        }
        _ => {
            // Information OAMPDU: Local Info TLV (Type 1, Len 16) + Remote Info TLV (Type 2, Len 16) + End TLV.
            for tlv_type in [0x01_u8, 0x02_u8] {
                out.push(tlv_type);
                out.push(16);
                out.push(0x01); // OAM Version 1
                out.extend_from_slice(&rev.to_be_bytes());
                out.push(0x00); // State
                out.push(0x15); // OAM Configuration
                out.extend_from_slice(&0x05EE_u16.to_be_bytes()); // OAMPDU Config (1518)
                out.extend_from_slice(&[0x00, 0x00, 0x00]); // OUI
                out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Vendor Specific Info
            }
            out.push(0x00); // End of TLVs
        }
    }

    if out.len() < 46 {
        out.resize(46, 0x00);
    }
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Builds a complete Ethernet II IEEE 802.3ah EFM OAM frame (`EtherType = 0x8809`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing fails.
pub fn build_efmoam_frame(
    ctx: &WireContext,
    spec: &EfmoamSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_efmoam_payload(ctx, spec, payload);
    let dst_mac = ctx.l2.dst_mac.unwrap_or(EFMOAM_MCAST_MAC);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8809,
        &pdu,
    ))
}

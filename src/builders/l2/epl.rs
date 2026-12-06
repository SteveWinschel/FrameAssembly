//! Ethernet POWERLINK (EPL, EPSG DS 301) Layer 2 wire frame builder.
//!
//! Synthesizes EPSG DS 301 Ethernet POWERLINK (`epl`) frames over Ethernet II (`EtherType =
//! 0x88AB`) addressed by default to the POWERLINK SoC multicast MAC `01:11:1E:00:00:01`.
//! Encodes the 3-byte common POWERLINK header (`MessageType`, `Destination`, `Source`) followed
//! by type-specific header structures for `soc` (`0x01` default), `preq` (`0x03`), `pres`
//! (`0x04`), `soa` (`0x05`), and `asnd` (`0x06`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b epl [soc|preq|pres|soa|asnd] [dstnode <u8>] [srcnode <u8>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::vec::Vec;

/// Default 8-byte `NMTCommand` body emitted for empty `epl asnd` frames (`svid = 0x04`).
pub(crate) const DEFAULT_EPL_ASND_BODY: [u8; 8] = [0u8; 8];

/// Builds an EPSG DS 301 Ethernet POWERLINK PDU payload (excluding Ethernet II header).
pub fn build_epl_payload(spec: &EplSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let msg_norm = spec
        .msg_type
        .unwrap_or("soc")
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "");

    let (mtyp, def_dst, def_src): (u8, u8, u8) = match msg_norm.as_str() {
        "preq" => (0x03, 1, 0xF0),
        "pres" => (0x04, 0xFF, 1),
        "soa" => (0x05, 0xFF, 0xF0),
        "asnd" => (0x06, 0xF0, 1),
        _ => (0x01, 0xFF, 0xF0),
    };
    let dst = spec.dst_node.unwrap_or(def_dst);
    let src = spec.src_node.unwrap_or(def_src);

    let mut out = Vec::with_capacity(32 + payload.len());
    out.push(mtyp);
    out.push(dst);
    out.push(src);

    match mtyp {
        0x03 => {
            // PReq: reserved(1), flags(1), reserved(1), PDOVersion(1), reserved(1), Size(2 LE)
            let pdo_len = payload.len().min(usize::from(u16::MAX)) as u16;
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
            out.extend_from_slice(&pdo_len.to_le_bytes());
            out.extend_from_slice(payload);
        }
        0x04 => {
            // PRes: NMTStatus(1), flags(1), PR/RS(1), PDOVersion(1), reserved(1), Size(2 LE)
            let pdo_len = payload.len().min(usize::from(u16::MAX)) as u16;
            out.extend_from_slice(&[0x1D, 0x00, 0x00, 0x00, 0x00]);
            out.extend_from_slice(&pdo_len.to_le_bytes());
            out.extend_from_slice(payload);
        }
        0x05 => {
            // SoA: NMTStatus(1), flags(1), reserved(1), RequestedServiceID(1), Target(1), EPLVersion(1), 20B SoA extension
            out.extend_from_slice(&[0x1D, 0x00, 0x00, 0x00, 0x00, 0x20]);
            out.extend_from_slice(&[0u8; 20]);
            out.extend_from_slice(payload);
        }
        0x06 => {
            // ASnd: ServiceID `0x04` (NMTCommand) with 8B stub when empty, or `0xFE` (Manufacturer-specific) for arbitrary payload
            if payload.is_empty() {
                out.push(0x04);
                out.extend_from_slice(&DEFAULT_EPL_ASND_BODY);
            } else {
                out.push(0xFE);
                out.extend_from_slice(payload);
            }
        }
        _ => {
            // SoC: reserved(1), flags(1), reserved(1), NetTime(8 LE), RelativeTime(8 LE)
            out.extend_from_slice(&[0x00, 0x00, 0x00]);
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(payload);
        }
    }
    out
}

/// Builds a complete IEEE 802.3 Ethernet II Ethernet POWERLINK frame (`EtherType = 0x88AB`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if L2 framing encounters invalid context constraints.
pub fn build_epl_frame(
    ctx: &WireContext,
    spec: &EplSpec<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = build_epl_payload(spec, payload);
    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x11, 0x1E, 0x00, 0x00, 0x01]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88AB,
        &pdu,
    ))
}

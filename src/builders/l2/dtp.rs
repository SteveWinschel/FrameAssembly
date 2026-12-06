//! Cisco Dynamic Trunking Protocol (`dtp`, LLC/SNAP PID `0x2004`) Layer 2 wire builder.
//!
//! Synthesizes Cisco Dynamic Trunking Protocol (`dtp`) frames over IEEE 802.3 LLC/SNAP
//! (`OUI = 00:00:0C`, `PID = 0x2004`) addressed by default to the Cisco multicast destination
//! `01:00:0C:CC:CC:CC`. [`build_dtp_payload`] emits DTP Version `1` followed by NUL-terminated
//! Domain (`0x0001`), Trunk Status (`0x0002`), Trunk Type (`0x0003`), and Neighbor Sender ID MAC
//! (`0x0004`) TLVs, while [`build_dtp_frame`] wraps the PDU in IEEE 802.3 LLC/SNAP.
//!
//! Canonical `.frasm` syntax:
//! `a -> b dtp [domain "<str>"] [trunkstatus <u8>] [trunktype <u8>] [neighbor <mac>]`

use alloc::format;
use alloc::vec::Vec;

use crate::ast::DtpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ieee8023_llc_frame;

/// Cisco shared Layer 2 multicast MAC (`01:00:0C:CC:CC:CC`).
const CISCO_MCAST_MAC: [u8; 6] = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];

/// Cisco SNAP header (`OUI = 00:00:0C`, `PID = 0x2004` for DTP).
const DTP_SNAP_HEADER: [u8; 5] = [0x00, 0x00, 0x0C, 0x20, 0x04];

/// Appends a 4-byte-header DTP TLV (`Type u16`, `TotalLength u16`, `Value`).
fn push_dtp_tlv(out: &mut Vec<u8>, tlv_type: u16, value: &[u8]) {
    let total_len = (4 + value.len()) as u16;
    out.extend_from_slice(&tlv_type.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(value);
}

/// Builds a Cisco DTP PDU body (after IEEE 802.3 LLC/SNAP `00:00:0C:0x2004` header).
pub fn build_dtp_payload(ctx: &WireContext, spec: &DtpSpec, payload: &[u8]) -> Vec<u8> {
    let domain = spec.domain.unwrap_or("CORP").as_bytes();
    let trunk_status = spec.trunk_status.unwrap_or(0x81);
    let trunk_type = spec.trunk_type.unwrap_or(0xA5);
    let neighbor = spec.neighbor.unwrap_or(ctx.src_mac);

    let dom_len = domain.len().min(250);
    let mut dom_val = Vec::with_capacity(dom_len + 1);
    dom_val.extend_from_slice(&domain[..dom_len]);
    dom_val.push(0x00); // Wireshark/Cisco DTP Domain TLV includes trailing NUL terminator

    let mut pdu = Vec::with_capacity(48 + payload.len());
    pdu.push(0x01); // DTP Version 1
    push_dtp_tlv(&mut pdu, 0x0001, &dom_val);
    push_dtp_tlv(&mut pdu, 0x0002, &[trunk_status]);
    push_dtp_tlv(&mut pdu, 0x0003, &[trunk_type]);
    push_dtp_tlv(&mut pdu, 0x0004, &neighbor);

    if !payload.is_empty() {
        pdu.extend_from_slice(payload);
    }
    pdu
}

/// Builds a complete IEEE 802.3 LLC/SNAP DTP frame (`00:00:0C`, PID `0x2004`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if IEEE 802.3 LLC/SNAP frame length exceeds 1500 bytes.
pub fn build_dtp_frame(
    ctx: &WireContext,
    spec: &DtpSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let body = build_dtp_payload(ctx, spec, payload);
    let mut snap_payload = Vec::with_capacity(DTP_SNAP_HEADER.len() + body.len());
    snap_payload.extend_from_slice(&DTP_SNAP_HEADER);
    snap_payload.extend_from_slice(&body);

    let llc_len = 3usize.saturating_add(snap_payload.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(format!(
            "IEEE 802.3 DTP LLC/SNAP length ({llc_len} bytes) exceeds 1500-byte maximum"
        )));
    }

    let dst_mac = ctx.l2.dst_mac.unwrap_or(CISCO_MCAST_MAC);
    Ok(build_ieee8023_llc_frame(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0xAA,
        0xAA,
        0x03,
        &snap_payload,
    ))
}

//! Cisco UniDirectional Link Detection (UDLD, RFC 5171) Layer 2 wire builder.
//!
//! Synthesizes Cisco UniDirectional Link Detection (`udld`, RFC 5171) frames over IEEE 802.3
//! LLC/SNAP (`OUI = 00:00:0C`, `PID = 0x0111`) addressed by default to the Cisco multicast MAC
//! `01:00:0C:CC:CC:CC`. [`build_udld_payload`] builds the UDLD PDU starting at the 4-byte UDLD
//! header (Version `1`, opcode `probe` `0x01`, `echo` `0x02`, or `flush` `0x03`, Flags `0x00`,
//! RFC 1071 checksum) plus Device ID, Port ID, Echo, Message Interval, and Timeout Interval TLVs,
//! while [`build_udld_frame`] wraps it inside 802.3 LLC/SNAP.
//!
//! Canonical `.frasm` syntax:
//! `a -> b udld [probe | echo | flush] [deviceid "<str>"] [portid "<str>"]`

use alloc::format;
use alloc::vec::Vec;

use crate::ast::UdldSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::{build_ieee8023_llc_frame, internet_checksum};

/// Cisco shared Layer 2 multicast MAC (`01:00:0C:CC:CC:CC`).
const CISCO_MCAST_MAC: [u8; 6] = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];

/// Cisco SNAP header (`OUI = 00:00:0C`, `PID = 0x0111` for UDLD).
const UDLD_SNAP_HEADER: [u8; 5] = [0x00, 0x00, 0x0C, 0x01, 0x11];

/// Appends a 4-byte-header UDLD TLV (`Type u16`, `TotalLength u16`, `Value`).
fn push_udld_tlv(out: &mut Vec<u8>, tlv_type: u16, value: &[u8]) {
    let total_len = (4 + value.len()) as u16;
    out.extend_from_slice(&tlv_type.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(value);
}

/// Builds a UDLD PDU body (after IEEE 802.3 LLC/SNAP `00:00:0C:0x0111` header).
pub fn build_udld_payload(_ctx: &WireContext, spec: &UdldSpec, payload: &[u8]) -> Vec<u8> {
    let opcode_val: u8 = match spec.opcode.unwrap_or("probe") {
        "echo" => 0x02,
        "flush" => 0x03,
        _ => 0x01,
    };
    let dev_id = spec.device_id.unwrap_or("switch1").as_bytes();
    let port_id = spec.port_id.unwrap_or("GigabitEthernet0/1").as_bytes();

    let mut pdu = Vec::with_capacity(64 + payload.len());
    // 4-byte UDLD Header: Version 1 (bits 7..5 = 001), Opcode (bits 4..0), Flags=0, Checksum=0.
    pdu.push(0x20 | (opcode_val & 0x1F));
    pdu.push(0x00);
    pdu.extend_from_slice(&[0x00, 0x00]);

    push_udld_tlv(&mut pdu, 0x0001, &dev_id[..dev_id.len().min(255)]);
    push_udld_tlv(&mut pdu, 0x0002, &port_id[..port_id.len().min(255)]);
    push_udld_tlv(&mut pdu, 0x0003, &[0x00, 0x00, 0x00, 0x00]); // Empty Echo TLV
    push_udld_tlv(&mut pdu, 0x0004, &[15]); // Message Interval (15s)
    push_udld_tlv(&mut pdu, 0x0005, &[5]); // Timeout Interval (5s)

    if !payload.is_empty() {
        pdu.extend_from_slice(payload);
    }

    let csum = internet_checksum(&[&pdu]);
    pdu[2..4].copy_from_slice(&csum.to_be_bytes());
    pdu
}

/// Builds a complete IEEE 802.3 LLC/SNAP UDLD frame (`00:00:0C`, PID `0x0111`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if IEEE 802.3 LLC/SNAP frame length exceeds 1500 bytes.
pub fn build_udld_frame(
    ctx: &WireContext,
    spec: &UdldSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let body = build_udld_payload(ctx, spec, payload);
    let mut snap_payload = Vec::with_capacity(UDLD_SNAP_HEADER.len() + body.len());
    snap_payload.extend_from_slice(&UDLD_SNAP_HEADER);
    snap_payload.extend_from_slice(&body);

    let llc_len = 3usize.saturating_add(snap_payload.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(format!(
            "IEEE 802.3 UDLD LLC/SNAP length ({llc_len} bytes) exceeds 1500-byte maximum"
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

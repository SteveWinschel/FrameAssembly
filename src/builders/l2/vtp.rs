//! Cisco VLAN Trunking Protocol (`vtp`, LLC/SNAP PID `0x2003`) Layer 2 wire builder.
//!
//! Synthesizes Cisco VLAN Trunking Protocol (`vtp`) frames over IEEE 802.3 LLC/SNAP
//! (`OUI = 00:00:0C`, `PID = 0x2003`) addressed by default to the Cisco multicast destination
//! `01:00:0C:CC:CC:CC`. [`build_vtp_payload`] builds the VTP Version `1` PDU supporting Summary
//! Advertisement (`0x01`), Subset Advertisement (`0x02`), Advertisement Request (`0x03`), and
//! Join (`0x04`) codes with a 32-byte null-padded Management Domain (`domain`) and 32-bit
//! `revision` number, while [`build_vtp_frame`] wraps it inside 802.3 LLC/SNAP.
//!
//! Canonical `.frasm` syntax:
//! `a -> b vtp [summaryadv | subsetadv | advreq | join] [domain "<str>"] [revision <u32>]`

use alloc::format;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::VtpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ieee8023_llc_frame;

/// Cisco shared Layer 2 multicast MAC (`01:00:0C:CC:CC:CC`).
const CISCO_MCAST_MAC: [u8; 6] = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];

/// Cisco SNAP header (`OUI = 00:00:0C`, `PID = 0x2003` for VTP).
const VTP_SNAP_HEADER: [u8; 5] = [0x00, 0x00, 0x0C, 0x20, 0x03];

/// Builds a Cisco VTP PDU body (after IEEE 802.3 LLC/SNAP `00:00:0C:0x2003` header).
pub fn build_vtp_payload(ctx: &WireContext, spec: &VtpSpec, payload: &[u8]) -> Vec<u8> {
    let mode = spec.code.unwrap_or("summaryadv");
    let domain = spec.domain.unwrap_or("CORP").as_bytes();
    let dom_len = domain.len().min(32);
    let revision = spec.revision.unwrap_or(1);

    let (code_byte, aux_byte): (u8, u8) = match mode {
        "subsetadv" => (0x02, 0x01),
        "advreq" => (0x03, 0x00),
        "join" => (0x04, 0x00),
        _ => (0x01, 0x00),
    };

    let mut pdu = Vec::with_capacity(172 + payload.len());
    pdu.push(0x01); // VTP Version 1
    pdu.push(code_byte);
    pdu.push(aux_byte); // Followers / Sequence / Reserved
    pdu.push(dom_len as u8);

    let mut dom_buf = [0u8; 32];
    dom_buf[..dom_len].copy_from_slice(&domain[..dom_len]);
    pdu.extend_from_slice(&dom_buf);

    match code_byte {
        0x01 => {
            pdu.extend_from_slice(&revision.to_be_bytes());
            let updater = match ctx.src_ip {
                IpAddr::V4(v4) if !v4.is_unspecified() => v4.octets(),
                _ => [10, 0, 0, 1],
            };
            pdu.extend_from_slice(&updater);
            pdu.extend_from_slice(b"930514000000"); // 12-byte Update Timestamp
            pdu.extend_from_slice(&[0u8; 16]); // 16-byte MD5 Digest
        }
        0x02 | 0x03 => {
            pdu.extend_from_slice(&revision.to_be_bytes());
        }
        0x04 => {
            // VTP Join: First VLAN ID (0), Last VLAN ID (1023), 128-byte active VLAN bitmap.
            pdu.extend_from_slice(&0_u16.to_be_bytes());
            pdu.extend_from_slice(&1023_u16.to_be_bytes());
            pdu.resize(pdu.len() + 128, 0x00);
        }
        _ => {}
    }

    if !payload.is_empty() {
        pdu.extend_from_slice(payload);
    }
    pdu
}

/// Builds a complete IEEE 802.3 LLC/SNAP VTP frame (`00:00:0C`, PID `0x2003`).
///
/// # Errors
/// Returns `CompilerError::BackendError` if IEEE 802.3 LLC/SNAP frame length exceeds 1500 bytes.
pub fn build_vtp_frame(
    ctx: &WireContext,
    spec: &VtpSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let body = build_vtp_payload(ctx, spec, payload);
    let mut snap_payload = Vec::with_capacity(VTP_SNAP_HEADER.len() + body.len());
    snap_payload.extend_from_slice(&VTP_SNAP_HEADER);
    snap_payload.extend_from_slice(&body);

    let llc_len = 3usize.saturating_add(snap_payload.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(format!(
            "IEEE 802.3 VTP LLC/SNAP length ({llc_len} bytes) exceeds 1500-byte maximum"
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

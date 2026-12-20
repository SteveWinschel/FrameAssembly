//! IEEE 802.1AB Link Layer Discovery Protocol (LLDP) wire frame builder.
//!
//! Synthesizes IEEE 802.1AB LLDP Data Units (LLDPDUs) over Ethernet II (`EtherType = 0x88CC`)
//! addressed to the nearest-bridge multicast MAC `01:80:C2:00:00:0E`. Each TLV header packs a
//! 7-bit TLV Type (`bits 15..9`) and a 9-bit TLV Information String Length (`bits 8..0`) in
//! big-endian byte order, emitting mandatory Chassis ID (`Type = 1`), Port ID (`Type = 2`),
//! and TTL (`Type = 3`) TLVs, optional System Name (`Type = 5`) and System Description (`Type = 6`)
//! TLVs, and the mandatory End Of LLDPDU (`Type = 0, Length = 0`) marker.
//!
//! Canonical `.frasm` syntax:
//! `a -> b lldp [chassisid "<str>"] [portid "<str>"] [ttl <u16>] [sysname "<str>"] [sysdesc "<str>"] [addr <ip>]`

use crate::ast::*;
use crate::builders::WireContext;
use crate::error::CompilerError;
use crate::packet::build_ethernet_and_l2;
use alloc::format;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Validates that an IEEE 802.1AB LLDP TLV information string fits in the 9-bit length field (`<= 511` bytes).
fn checked_lldp_tlv_len(label: &str, len: usize) -> Result<u16, CompilerError> {
    if len > 511 {
        return Err(CompilerError::BackendError(format!(
            "LLDP {label} TLV length ({len} bytes) exceeds the 511-byte IEEE 802.1AB 9-bit TLV limit"
        )));
    }
    Ok(len as u16)
}

/// Builds an IEEE 802.1AB LLDP wire frame.
///
/// # Errors
/// Returns `CompilerError::BackendError` if any LLDP TLV exceeds the 511-byte 9-bit limit.
pub fn build_lldp_frame(
    ctx: &WireContext,
    spec: &LldpSpec,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut lldpdu = Vec::with_capacity(64 + payload.len());

    // Chassis ID TLV (Type 1)
    let chassis = spec.chassis_id;
    if let Some(ch) = chassis {
        let ch_bytes = ch.as_bytes();
        let tlv_len = checked_lldp_tlv_len("Chassis ID", 1usize.saturating_add(ch_bytes.len()))?;
        let header: u16 = (1_u16 << 9) | tlv_len;
        lldpdu.extend_from_slice(&header.to_be_bytes());
        lldpdu.push(7); // Subtype 7: Locally assigned alphanumeric identifier
        lldpdu.extend_from_slice(ch_bytes);
    } else {
        // Default: Chassis ID Subtype 4 (MAC address)
        let header: u16 = (1_u16 << 9) | (7_u16 & 0x01FF);
        lldpdu.extend_from_slice(&header.to_be_bytes());
        lldpdu.push(4);
        lldpdu.extend_from_slice(&ctx.src_mac);
    }

    // Port ID TLV (Type 2)
    let port = spec.port_id.unwrap_or("eth0");
    let port_bytes = port.as_bytes();
    let port_tlv_len = checked_lldp_tlv_len("Port ID", 1usize.saturating_add(port_bytes.len()))?;
    let port_hdr: u16 = (2_u16 << 9) | port_tlv_len;
    lldpdu.extend_from_slice(&port_hdr.to_be_bytes());
    lldpdu.push(5); // Subtype 5: Interface name
    lldpdu.extend_from_slice(port_bytes);

    // TTL TLV (Type 3)
    let ttl_val = spec.ttl.unwrap_or(120);
    let ttl_hdr: u16 = (3_u16 << 9) | 2_u16;
    lldpdu.extend_from_slice(&ttl_hdr.to_be_bytes());
    lldpdu.extend_from_slice(&ttl_val.to_be_bytes());

    // Optional SysName TLV (Type 5)
    if let Some(sysname) = spec.sysname {
        let name_bytes = sysname.as_bytes();
        let name_len = checked_lldp_tlv_len("SysName", name_bytes.len())?;
        let hdr: u16 = (5_u16 << 9) | name_len;
        lldpdu.extend_from_slice(&hdr.to_be_bytes());
        lldpdu.extend_from_slice(name_bytes);
    }

    // Optional SysDesc TLV (Type 6)
    if let Some(sysdesc) = spec.sysdesc {
        let desc_bytes = sysdesc.as_bytes();
        let desc_len = checked_lldp_tlv_len("SysDesc", desc_bytes.len())?;
        let hdr: u16 = (6_u16 << 9) | desc_len;
        lldpdu.extend_from_slice(&hdr.to_be_bytes());
        lldpdu.extend_from_slice(desc_bytes);
    }

    // Optional Management Address TLV (Type 8, IEEE 802.1AB-2016 §8.5.9)
    if let Some(mgmt_ip) = spec.addr {
        match mgmt_ip {
            IpAddr::V4(v4) => {
                let hdr: u16 = (8_u16 << 9) | 12_u16;
                lldpdu.extend_from_slice(&hdr.to_be_bytes());
                lldpdu.push(5); // Mgmt Address String Length: 1 + 4
                lldpdu.push(1); // Subtype 1: IPv4
                lldpdu.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                let hdr: u16 = (8_u16 << 9) | 24_u16;
                lldpdu.extend_from_slice(&hdr.to_be_bytes());
                lldpdu.push(17); // Mgmt Address String Length: 1 + 16
                lldpdu.push(2); // Subtype 2: IPv6
                lldpdu.extend_from_slice(&v6.octets());
            }
        }
        lldpdu.push(2); // Interface Numbering Subtype 2: ifIndex
        lldpdu.extend_from_slice(&1_u32.to_be_bytes()); // Interface Number: 1
        lldpdu.push(0); // OID String Length: 0
    }

    // Custom injected payload bytes
    lldpdu.extend_from_slice(payload);

    // End of LLDPDU TLV (Type 0, Length 0)
    lldpdu.extend_from_slice(&0_u16.to_be_bytes());

    let dst_mac = ctx
        .l2
        .dst_mac
        .unwrap_or([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
    Ok(build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88CC,
        &lldpdu,
    ))
}

//! Foundry / Brocade Discovery Protocol (FDP) (`fdp`) Layer 2 wire builder.
//!
//! Standard: Foundry / Brocade FDP (SNAP 00:E0:52 PID 0x2000).

use crate::ast::FdpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `fdp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_fdp_frame(
    ctx: &WireContext<'_>,
    spec: &FdpSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1);
    let holdtime = spec.holdtime.unwrap_or(180);
    let mut fdp = Vec::with_capacity(64);
    fdp.push(ver);
    fdp.push(holdtime);
    fdp.extend_from_slice(&[0, 0]);
    if let Some(s) = spec.deviceid {
        let b = s.as_bytes();
        fdp.extend_from_slice(&0x0001u16.to_be_bytes());
        fdp.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
        fdp.extend_from_slice(b);
    }
    if let Some(IpAddr::V4(v4)) = spec.ipaddr {
        fdp.extend_from_slice(&0x0002u16.to_be_bytes());
        fdp.extend_from_slice(&8u16.to_be_bytes());
        fdp.extend_from_slice(&v4.octets());
    }
    if let Some(s) = spec.portid {
        let b = s.as_bytes();
        fdp.extend_from_slice(&0x0003u16.to_be_bytes());
        fdp.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
        fdp.extend_from_slice(b);
    }
    if let Some(cap) = spec.capability {
        fdp.extend_from_slice(&0x0004u16.to_be_bytes());
        fdp.extend_from_slice(&8u16.to_be_bytes());
        fdp.extend_from_slice(&cap.to_be_bytes());
    }
    if let Some(s) = spec.software {
        let b = s.as_bytes();
        fdp.extend_from_slice(&0x0005u16.to_be_bytes());
        fdp.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
        fdp.extend_from_slice(b);
    }
    if let Some(s) = spec.platform {
        let b = s.as_bytes();
        fdp.extend_from_slice(&0x0006u16.to_be_bytes());
        fdp.extend_from_slice(&((b.len() + 4) as u16).to_be_bytes());
        fdp.extend_from_slice(b);
    }
    if let Some(vid) = spec.vlanid {
        fdp.extend_from_slice(&0x000Au16.to_be_bytes());
        fdp.extend_from_slice(&6u16.to_be_bytes());
        fdp.extend_from_slice(&vid.to_be_bytes());
    }
    let csum = spec
        .checksum
        .unwrap_or_else(|| crate::builders::carriers::internet_checksum(&fdp));
    fdp[2..4].copy_from_slice(&csum.to_be_bytes());
    let mut body = Vec::with_capacity(8 + fdp.len() + payload_bytes.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0xE0, 0x52, 0x20, 0x00]);
    body.extend_from_slice(&fdp);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}

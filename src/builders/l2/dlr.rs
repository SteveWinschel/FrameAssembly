//! Device Level Ring (`dlr`) Layer 2 wire builder.
//!
//! Standard: ODVA CIP Volume 2 (EtherNet/IP DLR, EtherType `0x80E1`).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::DlrSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default DLR source IPv4 address (`10.0.0.1`).
pub(crate) const DEFAULT_SOURCE_IP: [u8; 4] = [10, 0, 0, 1];
/// Default DLR beacon interval in microseconds.
pub(crate) const DEFAULT_INTERVAL: u32 = 400;
/// Default DLR beacon timeout in microseconds.
pub(crate) const DEFAULT_TIMEOUT: u32 = 1960;

/// Builds a `dlr` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_dlr_frame(
    ctx: &WireContext<'_>,
    spec: &DlrSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let subtype = spec.subtype.unwrap_or(2);
    let version = spec.version.unwrap_or(1);
    let frametype = spec.frametype.unwrap_or(1);
    let dlrport = spec.dlrport.unwrap_or(1);
    let sourceip = match spec.sourceip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => DEFAULT_SOURCE_IP,
    };
    let seqid = spec.seqid.unwrap_or(1);
    let ringstate = spec.ringstate.unwrap_or(1);
    let precedence = spec.precedence.unwrap_or(0);
    let interval = spec.interval.unwrap_or(DEFAULT_INTERVAL);
    let timeout = spec.timeout.unwrap_or(DEFAULT_TIMEOUT);
    let numnodes = spec.numnodes.unwrap_or(0);
    let port1active = spec.port1active.unwrap_or(true);
    let port2active = spec.port2active.unwrap_or(true);

    let mut body = Vec::with_capacity(42 + payload_bytes.len());
    body.resize(42, 0u8);
    body[0] = subtype;
    body[1] = version;
    body[2] = frametype;
    body[3] = dlrport;
    body[4..8].copy_from_slice(&sourceip);
    body[8..12].copy_from_slice(&seqid.to_be_bytes());

    match frametype {
        1 | 8 => {
            body[12] = ringstate;
            body[13] = precedence;
            body[14..18].copy_from_slice(&interval.to_be_bytes());
            body[18..22].copy_from_slice(&timeout.to_be_bytes());
        }
        4 => {
            body[12] = u8::from(port1active) | (u8::from(port2active) << 1);
        }
        6 => {
            body[12] = ringstate;
        }
        7 => {
            body[12..14].copy_from_slice(&numnodes.to_be_bytes());
        }
        _ => {}
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x80E1,
        &body,
    ))
}

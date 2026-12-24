//! RTnet Real-Time MAC / TDMA (`rtmac`) Layer 2 wire builder.
//!
//! Standard: RTnet RTmac v2 / TDMA Discipline (EtherType `0x9021`).

use alloc::vec::Vec;

use crate::ast::RtmacSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default TDMA discipline identifier.
pub(crate) const DEFAULT_DISCIPLINE: u16 = 0x0001;
/// Default TDMA version value.
pub(crate) const DEFAULT_TDMA_VER: u16 = 0x0201;

/// Builds a `rtmac` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rtmac_frame(
    ctx: &WireContext<'_>,
    spec: &RtmacSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let discipline = spec.discipline.unwrap_or(DEFAULT_DISCIPLINE);
    let version = spec.version.unwrap_or(2);
    let tunnel = spec.tunnel.unwrap_or(false);
    let tdmaver = spec.tdmaver.unwrap_or(DEFAULT_TDMA_VER);
    let msgid = spec.msgid.unwrap_or(0);
    let cycle = spec.cycle.unwrap_or(1);
    let xmitstamp = spec.xmitstamp.unwrap_or(0);
    let schedxmit = spec.schedxmit.unwrap_or(0);
    let rplcycle = spec.rplcycle.unwrap_or(0);
    let rplslot = spec.rplslot.unwrap_or(0);
    let reqstamp = spec.reqstamp.unwrap_or(0);
    let rcvstamp = spec.rcvstamp.unwrap_or(0);

    let mut body = Vec::with_capacity(32 + payload_bytes.len());
    body.extend_from_slice(&discipline.to_be_bytes());
    body.push(version);
    body.push(u8::from(tunnel));

    if discipline == DEFAULT_DISCIPLINE && !tunnel {
        body.extend_from_slice(&tdmaver.to_be_bytes());
        body.extend_from_slice(&msgid.to_be_bytes());
        match msgid {
            0x0000 => {
                body.extend_from_slice(&cycle.to_be_bytes());
                body.extend_from_slice(&xmitstamp.to_be_bytes());
                body.extend_from_slice(&schedxmit.to_be_bytes());
            }
            0x0010 => {
                body.extend_from_slice(&xmitstamp.to_be_bytes());
                body.extend_from_slice(&rplcycle.to_be_bytes());
                body.extend_from_slice(&rplslot.to_be_bytes());
            }
            0x0011 => {
                body.extend_from_slice(&reqstamp.to_be_bytes());
                body.extend_from_slice(&rcvstamp.to_be_bytes());
                body.extend_from_slice(&xmitstamp.to_be_bytes());
            }
            _ => {
                body.resize(28, 0u8);
            }
        }
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x9021,
        &body,
    ))
}

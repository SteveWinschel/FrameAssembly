//! IEEE 1722 ACF CAN (`acfcan`) Layer 2 wire builder.
//!
//! Standard: IEEE 1722-2016 §9.4.2.

use alloc::vec::Vec;

use crate::ast::AcfcanSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_avtp_ntscf;
use crate::error::CompilerError;

/// Default `acf_msg_type` for `acfcan` per IEEE 1722-2016.
const ACF_MSG_TYPE: u8 = 0x01;

/// Default bus payload bytes matching the default wire body.
pub(crate) const DEF_BUSDATA: &[u8] = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

/// Minimum Ethernet L2 body length (60-byte frame minus 14-byte header).
const MIN_L2_BODY: usize = 46;

/// Builds a `acfcan` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_acfcan_frame(
    ctx: &WireContext<'_>,
    spec: &AcfcanSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let streamid = spec.streamid.unwrap_or(1);
    let seqnum = spec.seqnum.unwrap_or(1);
    let busdata = spec.busdata.as_deref().unwrap_or(DEF_BUSDATA);
    let pad = (4 - (busdata.len() % 4)) % 4;
    let msgts = spec.msgts.unwrap_or(0);
    let eff = spec.eff.unwrap_or(false);
    let fdf = spec.fdf.unwrap_or(false);
    let flags = ((pad as u8) << 6)
        | (u8::from(msgts != 0) << 5)
        | (u8::from(eff) << 3)
        | (u8::from(fdf) << 1);
    let busid = spec.busid.unwrap_or(1) & 0x1F;
    let canid = spec.canid.unwrap_or(0x0123) & 0x1FFF_FFFF;
    let mut acf_payload = Vec::with_capacity(14 + busdata.len());
    acf_payload.push(flags);
    acf_payload.push(busid);
    acf_payload.extend_from_slice(&msgts.to_be_bytes());
    acf_payload.extend_from_slice(&canid.to_be_bytes());
    acf_payload.extend_from_slice(busdata);
    let mut body = build_avtp_ntscf(streamid, ACF_MSG_TYPE, &acf_payload);
    if let Some(seq) = body.get_mut(3) {
        *seq = seqnum;
    }
    if body.len() < MIN_L2_BODY {
        body.resize(MIN_L2_BODY, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x22F0,
        &body,
    ))
}

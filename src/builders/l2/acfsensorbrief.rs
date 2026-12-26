//! IEEE 1722 ACF Sensor Brief (`acfsensorbrief`) Layer 2 wire builder.
//!
//! Standard: IEEE 1722-2016 §9.4.10.

use alloc::vec::Vec;

use crate::ast::AcfsensorbriefSpec;
use crate::builders::WireContext;
use crate::builders::carriers::build_avtp_ntscf;
use crate::error::CompilerError;

/// Default `acf_msg_type` for `acfsensorbrief` per IEEE 1722-2016.
const ACF_MSG_TYPE: u8 = 0x09;

/// Default bus payload bytes matching the default wire body.
pub(crate) const DEF_BUSDATA: &[u8] = &[0x01, 0x02, 0x03, 0x04];

/// Minimum Ethernet L2 body length (60-byte frame minus 14-byte header).
const MIN_L2_BODY: usize = 46;

/// Builds a `acfsensorbrief` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_acfsensorbrief_frame(
    ctx: &WireContext<'_>,
    spec: &AcfsensorbriefSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let streamid = spec.streamid.unwrap_or(1);
    let seqnum = spec.seqnum.unwrap_or(1);
    let busdata = spec.busdata.as_deref().unwrap_or(DEF_BUSDATA);
    let pad = (4 - (busdata.len() % 4)) % 4;
    let has_ts = spec.msgts.is_some();
    let flags = ((pad as u8) << 6) | (u8::from(has_ts) << 5);
    let busid = spec.busid.unwrap_or(1) & 0x1F;
    let mut acf_payload = Vec::with_capacity(2 + usize::from(has_ts) * 8 + busdata.len());
    acf_payload.push(flags);
    acf_payload.push(busid);
    if let Some(msgts) = spec.msgts {
        acf_payload.extend_from_slice(&msgts.to_be_bytes());
    }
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

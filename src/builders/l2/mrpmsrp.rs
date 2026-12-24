//! IEEE 802.1Qat Multiple Stream Reservation Protocol (`mrpmsrp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1Qat-2010 / IEEE 802.1Q.

use crate::ast::MrpmsrpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `mrpmsrp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mrpmsrp_frame(
    ctx: &WireContext<'_>,
    spec: &MrpmsrpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let version = spec.version.unwrap_or(0);
    let attrtype = spec.attrtype.unwrap_or(4);
    let leaveall = u16::from(spec.leaveall.unwrap_or(0) & 0x07);
    let numvals = spec.numvals.unwrap_or(1) & 0x1FFF;
    let srclassid = spec.srclassid.unwrap_or(6);
    let srclassprio = spec.srclassprio.unwrap_or(2);
    let srvid = spec.srvid.unwrap_or(2) & 0x0FFF;
    let streamid = spec.streamid.unwrap_or(0);
    let dstaddr = spec.dstaddr.unwrap_or([0x91, 0xE0, 0xF0, 0x00, 0x00, 0x01]);
    let framesize = spec.framesize.unwrap_or(128);
    let interval = spec.interval.unwrap_or(1);
    let accumlat = spec.accumlat.unwrap_or(0);
    let packed = spec.event1.unwrap_or(1).min(5) * 36;
    let default_attrlen = match attrtype {
        1 | 2 => 25u8,
        3 => 8u8,
        _ => 4u8,
    };
    let attrlen = spec.attrlen.unwrap_or(default_attrlen);
    let mut msg = Vec::with_capacity(40);
    msg.extend_from_slice(&((leaveall << 13) | numvals).to_be_bytes());
    match attrtype {
        1 | 2 => {
            msg.extend_from_slice(&streamid.to_be_bytes());
            msg.extend_from_slice(&dstaddr);
            msg.extend_from_slice(&srvid.to_be_bytes());
            msg.extend_from_slice(&framesize.to_be_bytes());
            msg.extend_from_slice(&interval.to_be_bytes());
            msg.push((srclassprio & 0x07) << 5);
            msg.extend_from_slice(&accumlat.to_be_bytes());
        }
        3 => {
            msg.extend_from_slice(&streamid.to_be_bytes());
        }
        _ => {
            msg.push(srclassid);
            msg.push(srclassprio);
            msg.extend_from_slice(&srvid.to_be_bytes());
        }
    }
    msg.push(packed);
    msg.extend_from_slice(&[0, 0]);
    let listlen = spec.listlen.unwrap_or(if attrtype == 4 && msg.len() <= 10 {
        10
    } else {
        msg.len() as u16
    });
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.push(version);
    body.push(attrtype);
    body.push(attrlen);
    body.extend_from_slice(&listlen.to_be_bytes());
    body.extend_from_slice(&msg);
    if body.len() < 46 {
        body.resize(46, 0);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x22EA,
        &body,
    ))
}

//! MEF 16 Ethernet Local Management Interface (E-LMI) (`elmi`) Layer 2 wire builder.
//!
//! Standard: MEF 16 Implementation Agreement.

use crate::ast::ElmiSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `elmi` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_elmi_frame(
    ctx: &WireContext<'_>,
    spec: &ElmiSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1);
    let mut msgtype = spec.msgtype.unwrap_or(0x75);
    if spec.enquiry == Some(true) {
        msgtype = 0x75;
    }
    if spec.status == Some(true) {
        msgtype = 0x7D;
    }
    let reporttype = spec.reporttype.unwrap_or(0);
    let sendseq = spec.sendseq.unwrap_or(1);
    let recvseq = spec.recvseq.unwrap_or(0);
    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    body.push(ver);
    body.push(msgtype);
    body.push(0x01);
    body.push(0x01);
    body.push(reporttype);
    let has_ies = sendseq != 1
        || recvseq != 0
        || spec.datainst.is_some()
        || spec.evcid.is_some()
        || spec.evcstatus.is_some()
        || spec.uniname.is_some()
        || spec.cevlans.is_some();
    if has_ies {
        body.extend_from_slice(&[0x02, 0x02, sendseq, recvseq]);
        if let Some(di) = spec.datainst {
            body.push(0x03);
            body.push(4);
            body.extend_from_slice(&di.to_be_bytes());
        }
        if spec.evcid.is_some() || spec.evcstatus.is_some() {
            body.push(0x21);
            body.push(3);
            body.extend_from_slice(&spec.evcid.unwrap_or(0).to_be_bytes());
            body.push(spec.evcstatus.unwrap_or(0));
        }
        if let Some(uni) = spec.uniname {
            let ub = uni.as_bytes();
            body.push(0x11);
            body.push(ub.len() as u8);
            body.extend_from_slice(ub);
        }
        if let Some(ce) = spec.cevlans.as_deref() {
            body.push(0x23);
            body.push(ce.len() as u8);
            body.extend_from_slice(ce);
        }
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88EE,
        &body,
    ))
}

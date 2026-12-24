//! evolved Common Public Radio Interface (`ecpri`) Layer 2 wire builder.
//!
//! Standard: eCPRI v2.0.

use crate::ast::EcpriSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ecpri` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ecpri_frame(
    ctx: &WireContext<'_>,
    spec: &EcpriSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let revision = spec.revision.unwrap_or(1) & 0x0F;
    let b0 = (revision << 4) | u8::from(spec.concat);
    let mut msgtype = 0x05u8;
    if spec.iqdata {
        msgtype = 0x00;
    }
    if spec.bitseq {
        msgtype = 0x01;
    }
    if spec.rtctrl {
        msgtype = 0x02;
    }
    if spec.genxfer {
        msgtype = 0x03;
    }
    if spec.rmemaccess {
        msgtype = 0x04;
    }
    if spec.owdelay {
        msgtype = 0x05;
    }
    if spec.remotereset {
        msgtype = 0x06;
    }
    if spec.eventind {
        msgtype = 0x07;
    }
    if let Some(m) = spec.msgtype {
        msgtype = m;
    }

    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.extend_from_slice(&[b0, msgtype, 0, 0]);
    if msgtype == 0x05 {
        body.push(spec.measid.unwrap_or(0x11));
        body.push(spec.actiontype.unwrap_or(0));
        body.extend_from_slice(&[0u8; 10]);
        body.extend_from_slice(&spec.compvalue.unwrap_or(0).to_be_bytes());
    } else if msgtype == 0x06 {
        body.extend_from_slice(&spec.resetid.unwrap_or(1).to_be_bytes());
        body.extend_from_slice(&[0x01, 0x00]);
    } else {
        body.extend_from_slice(&[0u8; 4]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let psize = (body.len() - 4).min(usize::from(u16::MAX)) as u16;
    body[2..4].copy_from_slice(&psize.to_be_bytes());
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xAEFE,
        &body,
    ))
}

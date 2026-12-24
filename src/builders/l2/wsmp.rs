//! WAVE Short Message Protocol (IEEE 1609.3 WSMP) (`wsmp`) Layer 2 wire builder.
//!
//! Standard: IEEE Std 1609.3-2016.

use crate::ast::WsmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `wsmp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_wsmp_frame(
    ctx: &WireContext<'_>,
    spec: &WsmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(2) & 0x0F;
    let subtype = spec.subtype.unwrap_or(0) & 0x0F;
    let optind = spec.optind.unwrap_or(false)
        || spec.channel.is_some()
        || spec.datarate.is_some()
        || spec.txpower.is_some();
    let tpid = spec.tpid.unwrap_or(0);
    let psid = spec.psid.unwrap_or(0x20);
    let elemid = spec.elemid.unwrap_or(0x80);
    let data = spec.wsmdata.as_deref().unwrap_or(b"TEST");
    let wsmlen = spec.wsmlen.unwrap_or(data.len() as u16);
    let mut body = Vec::with_capacity(24 + data.len() + payload_bytes.len());
    if ver >= 3 {
        body.push((subtype << 4) | (u8::from(optind) << 3) | ver);
        if optind {
            let mut ext_count = 0u8;
            if spec.channel.is_some() {
                ext_count += 1;
            }
            if spec.datarate.is_some() {
                ext_count += 1;
            }
            if spec.txpower.is_some() {
                ext_count += 1;
            }
            body.push(ext_count);
            if let Some(ch) = spec.channel {
                body.extend_from_slice(&[15, 1, ch]);
            }
            if let Some(dr) = spec.datarate {
                body.extend_from_slice(&[16, 1, dr]);
            }
            if let Some(tp) = spec.txpower {
                body.extend_from_slice(&[4, 1, tp as u8]);
            }
        }
        body.push(tpid);
        body.push((psid & 0x7F) as u8);
        body.push((wsmlen & 0x7F) as u8);
        body.extend_from_slice(data);
    } else {
        body.push(ver);
        body.push((psid & 0x7F) as u8);
        if let Some(ch) = spec.channel {
            body.extend_from_slice(&[15, 1, ch]);
        }
        if let Some(dr) = spec.datarate {
            body.extend_from_slice(&[16, 1, dr]);
        }
        if let Some(tp) = spec.txpower {
            body.extend_from_slice(&[4, 1, tp as u8]);
        }
        body.push(elemid);
        body.extend_from_slice(&wsmlen.to_be_bytes());
        body.extend_from_slice(data);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88DC,
        &body,
    ))
}

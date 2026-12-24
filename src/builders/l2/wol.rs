//! Wake-on-LAN Magic Packet (WoL) (`wol`) Layer 2 wire builder.
//!
//! Standard: AMD Magic Packet Technology White Paper (0x0842).

use crate::ast::WolSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `wol` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_wol_frame(
    ctx: &WireContext<'_>,
    spec: &WolSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let targetmac = spec
        .targetmac
        .unwrap_or([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let syncbytes = spec.syncbytes.unwrap_or(6);
    let reps = spec.repetitions.unwrap_or(16);
    let _ = spec.porttag;
    let _ = spec.repeatcount;
    let mut body = Vec::with_capacity(
        usize::from(syncbytes) + usize::from(reps) * 6 + 64 + payload_bytes.len(),
    );
    body.resize(usize::from(syncbytes), 0xFF);
    for _ in 0..reps {
        body.extend_from_slice(&targetmac);
    }
    if spec.secureon == Some(true) || spec.password.is_some() {
        if let Some(pw) = spec.password.as_deref() {
            body.extend_from_slice(pw);
        } else {
            body.extend_from_slice(&[0u8; 6]);
        }
    }
    let padlen = spec.padlen.unwrap_or(0);
    if padlen > 0 {
        body.resize(body.len() + usize::from(padlen), 0);
    }
    let dst_mac = if spec.unicast == Some(true) {
        targetmac
    } else if spec.broadcast == Some(true) {
        [0xFF; 6]
    } else {
        ctx.dst_mac
    };
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x0842,
        &body,
    ))
}

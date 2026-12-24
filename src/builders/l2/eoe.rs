//! Ethernet over EtherCAT (EoE) (`eoe`) Layer 2 wire builder.
//!
//! Standard: ETG.1000.6 EoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x02).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::EoeSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `eoe` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x16, 0x10, 0x05, 0x01, 0x01, 0x10, 0x00, 0x10, 0x0A, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x02, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `eoe` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_eoe_frame(
    ctx: &WireContext<'_>,
    spec: &EoeSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mbprio = spec.mbprio.unwrap_or(0);
    let mbcnt = spec.mbcnt.unwrap_or(1);
    let eoetype = spec.eoetype.unwrap_or(0);
    let eoeport = spec.eoeport.unwrap_or(0);
    let lastfrag = spec.lastfrag.unwrap_or(false);
    let fragno = spec.fragno.unwrap_or(0);
    let frameno = spec.frameno.unwrap_or(0);
    if mbprio > 3 || mbcnt > 7 || eoetype > 15 || eoeport > 15 || fragno > 63 || frameno > 15 {
        return Err(CompilerError::BackendError(String::from(
            "eoe bitfield out of range",
        )));
    }
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(adp) = spec.adp {
        body[4..6].copy_from_slice(&adp.to_le_bytes());
    }
    if let Some(ado) = spec.ado {
        body[6..8].copy_from_slice(&ado.to_le_bytes());
    }
    body[16] = 0x02 | (mbprio << 6);
    body[17] = mbcnt << 4;
    body[18] = (eoeport << 4) | eoetype;
    body[19] = u8::from(lastfrag);
    body[20] = fragno;
    body[21] = frameno;
    if let Some(wkc) = spec.wkc {
        body[22..24].copy_from_slice(&wkc.to_le_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x88A4,
        &body,
    ))
}

//! NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) (`netbiosllc`) Layer 2 wire builder.
//!
//! Standard: IBM NetBIOS Frames / RFC 1001/1002 precursor (DSAP/SSAP 0xF0).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::NetbiosllcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `netbiosllc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xF0, 0xF0, 0x03, 0x2C, 0x00, 0xFF, 0xEF, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `netbiosllc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_netbiosllc_frame(
    ctx: &WireContext<'_>,
    spec: &NetbiosllcSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(nblen) = spec.nblen {
        body[3..5].copy_from_slice(&nblen.to_le_bytes());
    }
    if let Some(delim) = spec.delim {
        body[5..7].copy_from_slice(&delim.to_be_bytes());
    }
    if let Some(nbcmd) = spec.nbcmd {
        body[7] = nbcmd;
    }
    if let Some(optdata1) = spec.optdata1 {
        body[8] = optdata1;
    }
    if let Some(optdata2) = spec.optdata2 {
        body[9..11].copy_from_slice(&optdata2.to_le_bytes());
    }
    if let Some(nbxmit) = spec.nbxmit {
        body[11..13].copy_from_slice(&nbxmit.to_le_bytes());
    }
    if let Some(nbrsp) = spec.nbrsp {
        body[13..15].copy_from_slice(&nbrsp.to_le_bytes());
    }
    if let Some(destname) = spec.destname {
        let nb = destname.as_bytes();
        if nb.len() > 16 {
            return Err(CompilerError::BackendError(String::from(
                "netbiosllc destname exceeds 16 bytes",
            )));
        }
        body[15..31].fill(0);
        body[15..15 + nb.len()].copy_from_slice(nb);
    }
    if let Some(srcname) = spec.srcname {
        let nb = srcname.as_bytes();
        if nb.len() > 16 {
            return Err(CompilerError::BackendError(String::from(
                "netbiosllc srcname exceeds 16 bytes",
            )));
        }
        body[31..47].fill(0);
        body[31..31 + nb.len()].copy_from_slice(nb);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x002F,
        &body,
    ))
}

//! File Access over EtherCAT (FoE) (`foe`) Layer 2 wire builder.
//!
//! Standard: ETG.1000.6 FoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::FoeSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `foe` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x18, 0x10, 0x05, 0x01, 0x01, 0x10, 0x00, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x04, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `foe` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_foe_frame(
    ctx: &WireContext<'_>,
    spec: &FoeSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mbprio = spec.mbprio.unwrap_or(0);
    let mbcnt = spec.mbcnt.unwrap_or(1);
    if mbprio > 3 || mbcnt > 7 {
        return Err(CompilerError::BackendError(String::from(
            "foe mbprio or mbcnt out of range",
        )));
    }
    let foedata = spec.foedata.as_deref().unwrap_or(&[]);
    let mbx_len = 6usize.saturating_add(foedata.len());
    let dgram_len = 6usize.saturating_add(mbx_len);
    let frame_len = 12usize.saturating_add(dgram_len);
    if frame_len > 0x07FF {
        return Err(CompilerError::BackendError(String::from(
            "foe foedata exceeds EtherCAT 11-bit frame length",
        )));
    }
    let frame_hdr = 0x1000u16
        | u16::try_from(frame_len)
            .map_err(|_| CompilerError::BackendError(String::from("foe frame length overflow")))?;
    let dgram_len_u16 = u16::try_from(dgram_len)
        .map_err(|_| CompilerError::BackendError(String::from("foe dgram length overflow")))?;
    let mbx_len_u16 = u16::try_from(mbx_len)
        .map_err(|_| CompilerError::BackendError(String::from("foe mailbox length overflow")))?;
    let mut body =
        Vec::with_capacity((26 + foedata.len()).max(DEFAULT_BODY.len()) + payload_bytes.len());
    body.extend_from_slice(&frame_hdr.to_le_bytes());
    body.extend_from_slice(&[0x05, 0x01]);
    body.extend_from_slice(&spec.adp.unwrap_or(4097).to_le_bytes());
    body.extend_from_slice(&spec.ado.unwrap_or(4096).to_le_bytes());
    body.extend_from_slice(&dgram_len_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&mbx_len_u16.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.push(0x04 | (mbprio << 6));
    body.push(mbcnt << 4);
    body.push(spec.opcode.unwrap_or(1));
    body.push(0x00);
    body.extend_from_slice(&spec.password.unwrap_or(0).to_le_bytes());
    body.extend_from_slice(foedata);
    body.extend_from_slice(&spec.wkc.unwrap_or(1).to_le_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    } else if body.len() < DEFAULT_BODY.len() {
        body.resize(DEFAULT_BODY.len(), 0);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x88A4,
        &body,
    ))
}

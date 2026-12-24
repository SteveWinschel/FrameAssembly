//! TPM 2.0 Command/Response Protocol (`tpm`) wire payload builder.
//!
//! Standard: TCG TPM 2.0 Library Specification Part 3 (TCP 2321-2322).

use alloc::vec::Vec;

use crate::ast::TpmSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tpm` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00,
];

/// Builds a `tpm` wire payload from `spec` and `payload_bytes`.
pub fn build_tpm_payload(_ctx: &WireContext<'_>, spec: &TpmSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == TpmSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let tag = spec.tag.unwrap_or(0x8001);
    let cmdcode = spec.cmdcode.unwrap_or(0x0144);
    let response = spec.response.unwrap_or(false);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);

    let mut params = Vec::with_capacity(12 + bodyhex.len());
    if !response && bodyhex.is_empty() {
        match cmdcode {
            0x0144 => params.extend_from_slice(&spec.startup.unwrap_or(0).to_be_bytes()),
            0x017B => params.extend_from_slice(&spec.bytesreq.unwrap_or(0).to_be_bytes()),
            0x017A => {
                params.extend_from_slice(&spec.cap.unwrap_or(0).to_be_bytes());
                params.extend_from_slice(&spec.prop.unwrap_or(0).to_be_bytes());
                params.extend_from_slice(&spec.propcount.unwrap_or(0).to_be_bytes());
            }
            _ => {}
        }
    } else {
        params.extend_from_slice(bodyhex);
    }

    let total_len = match spec.paramsize {
        Some(len) if (len as usize) > 10 + params.len() && (len as usize) <= 65536 => len as usize,
        _ => 10 + params.len(),
    };
    let mut out = alloc::vec![0u8; total_len];
    out[0..2].copy_from_slice(&tag.to_be_bytes());
    out[2..6].copy_from_slice(&(total_len as u32).to_be_bytes());
    out[6..10].copy_from_slice(&cmdcode.to_be_bytes());
    out[10..10 + params.len()].copy_from_slice(&params);
    out.extend_from_slice(payload_bytes);
    out
}

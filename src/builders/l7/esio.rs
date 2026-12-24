//! SAIA Ether-S-I/O (`esio`) wire payload builder.
//!
//! Standard: Saia-Burgess Controls (Honeywell) Ether-S-I/O.

use alloc::vec::Vec;

use crate::ast::EsioSpec;
use crate::builders::WireContext;

/// Default tail bytes `[30..36]` emitted for zero-modifier `esio` data transfers.
pub(crate) const DEFAULT_TAIL: &[u8] = &[0x00, 0x00, 0x00, 0x02, 0x00, 0x02];

/// Builds a `esio` wire payload from `spec` and `payload_bytes`.
pub fn build_esio_payload(
    _ctx: &WireContext<'_>,
    spec: &EsioSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let tlgtype = spec.tlgtype.unwrap_or(1);
    let version = spec.version.unwrap_or(0);
    let txid = spec.txid.unwrap_or(1);
    let tlgid = spec.tlgid.unwrap_or(1);
    let srcstation = spec.srcstation.unwrap_or(1);
    let nbrtransfers = spec.nbrtransfers.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let transferid = spec.transferid.unwrap_or(0);
    let dststation = spec.dststation.unwrap_or(1);
    let riostatus = spec.riostatus.unwrap_or(0);
    let riolost = spec.riolost.unwrap_or(0);

    let mut body = Vec::with_capacity(40 + payload_bytes.len());
    body.extend_from_slice(b"ESIO");
    body.extend_from_slice(&tlgtype.to_be_bytes());
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&txid.to_be_bytes());
    body.extend_from_slice(&tlgid.to_be_bytes());
    body.extend_from_slice(&srcstation.to_be_bytes());

    if tlgtype == 2 {
        body.push(riostatus);
        body.push(riolost);
        body.extend_from_slice(&0u16.to_be_bytes());
    } else {
        body.push(nbrtransfers);
        body.push(flags);
        body.extend_from_slice(&transferid.to_be_bytes());
        body.extend_from_slice(&dststation.to_be_bytes());
        match &spec.iodata {
            Some(io) if io.as_slice() != [0x00, 0x02] => {
                let dlen = u16::try_from(io.len()).unwrap_or(u16::MAX);
                body.extend_from_slice(&dlen.to_be_bytes());
                body.extend_from_slice(&io[..usize::from(dlen)]);
            }
            _ => {
                body.extend_from_slice(DEFAULT_TAIL);
            }
        }
    }

    let auto_len = u16::try_from(body.len().saturating_sub(10)).unwrap_or(u16::MAX);
    let esiolen = spec.esiolen.unwrap_or(auto_len);
    body[8..10].copy_from_slice(&esiolen.to_be_bytes());

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

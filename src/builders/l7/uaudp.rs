//! Alcatel-Lucent Universal Alcatel over UDP (`uaudp`) Layer 7 wire payload builder.
//!
//! Standard: Alcatel-Lucent UA/UDP (UDP 32000/32512, Wireshark packet-uaudp.c).

use alloc::vec::Vec;

use crate::ast::UaudpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `uaudp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00];

/// Builds a `uaudp` wire payload from `spec` and `payload_bytes`.
pub fn build_uaudp_payload(
    _ctx: &WireContext<'_>,
    spec: &UaudpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == UaudpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.push(spec.opcode.unwrap_or(0));
    out.push(spec.version.unwrap_or(0));
    out.push(0x00);
    if let Some(v) = spec.winsize {
        out.extend_from_slice(&[0x02, 0x02]);
        out.extend_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.mtu {
        out.extend_from_slice(&[0x03, 0x02]);
        out.extend_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.qostos {
        out.extend_from_slice(&[0x04, 0x01, v]);
    }
    if let Some(v) = spec.qosvlid {
        out.extend_from_slice(&[0x05, 0x02]);
        out.extend_from_slice(&(v & 0x0FFF).to_be_bytes());
    }
    if let Some(v) = spec.qospri {
        out.extend_from_slice(&[0x06, 0x01, v & 0x07]);
    }
    if let Some(data) = spec.data.as_deref() {
        out.extend_from_slice(data);
    }
    out.extend_from_slice(payload_bytes);
    out
}

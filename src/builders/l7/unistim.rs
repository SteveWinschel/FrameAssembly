//! Nortel/Avaya UNISTIM IP Phone Protocol (`unistim`) Layer 7 wire payload builder.
//!
//! Standard: Nortel UNISTIM Protocol (UDP 5000/5001, Wireshark packet-unistim.c).

use alloc::vec::Vec;

use crate::ast::UnistimSpec;
use crate::builders::WireContext;

/// Default zero-modifier `unistim` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
];

/// Default UNISTIM RUDP sequence number (`1`).
const DEFAULT_SEQNUM: u32 = 1;
/// Default UNISTIM packet type (`2` = DATA).
const DEFAULT_PKTTYPE: u8 = 2;
/// Default UNISTIM command payload bytes.
const DEFAULT_DATA: &[u8] = &[0u8; 12];

/// Builds a `unistim` wire payload from `spec` and `payload_bytes`.
pub fn build_unistim_payload(
    _ctx: &WireContext<'_>,
    spec: &UnistimSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == UnistimSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(6 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.seqnum.unwrap_or(DEFAULT_SEQNUM).to_be_bytes());
    out.push(spec.pkttype.unwrap_or(DEFAULT_PKTTYPE));
    out.push(spec.add.unwrap_or(0));
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}

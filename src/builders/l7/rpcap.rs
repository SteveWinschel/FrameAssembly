//! Remote Packet Capture (RPCAP) (`rpcap`) Layer 7 wire payload builder.
//!
//! Standard: WinPcap/Npcap Remote Packet Capture Protocol (Wireshark packet-rpcap.c).

use alloc::vec::Vec;

use crate::ast::RpcapSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rpcap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `rpcap` wire payload from `spec` and `payload_bytes`.
pub fn build_rpcap_payload(
    _ctx: &WireContext<'_>,
    spec: &RpcapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RpcapSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let length = spec
        .length
        .unwrap_or_else(|| u32::try_from(data.len()).unwrap_or(u32::MAX));
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(0));
    out.push(spec.msgtype.unwrap_or(2));
    out.extend_from_slice(&spec.value.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}

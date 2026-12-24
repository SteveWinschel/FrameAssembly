//! Tencent OICQ / QQ Instant Messaging (`oicq`) Layer 7 wire payload builder.
//!
//! Standard: Tencent OICQ/QQ wire spec (Wireshark packet-oicq.c).

use alloc::vec::Vec;

use crate::ast::OicqSpec;
use crate::builders::WireContext;

/// Default zero-modifier `oicq` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x06, 0x2E, 0x00, 0x22, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x03,
];

/// Default OICQ client version tag (`0x062E`).
const DEFAULT_VERSION: u16 = 0x062E;
/// Default OICQ command opcode (`0x0022`).
const DEFAULT_COMMAND: u16 = 0x0022;
/// Default OICQ sequence number (`1`).
const DEFAULT_SEQNUM: u16 = 1;
/// Default OICQ numeric user ID (`0x01020304`).
const DEFAULT_QQID: u32 = 0x0102_0304;
/// Default OICQ body bytes.
const DEFAULT_DATA: &[u8] = &[0x00, 0x00, 0x00, 0x00];

/// Builds a `oicq` wire payload from `spec` and `payload_bytes`.
pub fn build_oicq_payload(
    _ctx: &WireContext<'_>,
    spec: &OicqSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == OicqSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(12 + data.len() + payload_bytes.len());
    out.push(spec.flag.unwrap_or(0x02));
    out.extend_from_slice(&spec.version.unwrap_or(DEFAULT_VERSION).to_be_bytes());
    out.extend_from_slice(&spec.command.unwrap_or(DEFAULT_COMMAND).to_be_bytes());
    out.extend_from_slice(&spec.seqnum.unwrap_or(DEFAULT_SEQNUM).to_be_bytes());
    out.extend_from_slice(&spec.qqid.unwrap_or(DEFAULT_QQID).to_be_bytes());
    out.extend_from_slice(data);
    out.push(0x03);
    out.extend_from_slice(payload_bytes);
    out
}

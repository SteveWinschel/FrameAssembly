//! IEX-TP Market Data Transport Protocol (`iexdeep`) Layer 7 wire payload builder.
//!
//! Standard: IEX-TP v1.0 Spec (<https://iextrading.com/docs/IEX%20Transport%20Specification.pdf>).

use alloc::vec::Vec;

use crate::ast::IexdeepSpec;
use crate::builders::WireContext;

/// Default send timestamp in nanoseconds (`0x1797_9CFE_362A_0000`).
pub(crate) const DEFAULT_SENDTIME: u64 = 1_700_000_000_000_000_000;

/// Builds an `iexdeep` wire payload from `spec` and `payload_bytes`.
pub fn build_iexdeep_payload(
    _ctx: &WireContext<'_>,
    spec: &IexdeepSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let protocolid = spec.protocolid.unwrap_or(0x8003);
    let channelid = spec.channelid.unwrap_or(1);
    let sessionid = spec.sessionid.unwrap_or(1);
    let msg_body = spec.body.as_deref().unwrap_or(&[]);
    let paylen = spec
        .paylen
        .unwrap_or_else(|| u16::try_from(msg_body.len()).unwrap_or(u16::MAX));
    let msgcount = spec.msgcount.unwrap_or(0);
    let streamoffset = spec.streamoffset.unwrap_or(0);
    let firstseq = spec.firstseq.unwrap_or(0);
    let sendtime = spec.sendtime.unwrap_or(DEFAULT_SENDTIME);

    let mut out = Vec::with_capacity(40 + msg_body.len() + payload_bytes.len());
    out.push(version);
    out.push(0x00);
    out.extend_from_slice(&protocolid.to_le_bytes());
    out.extend_from_slice(&channelid.to_le_bytes());
    out.extend_from_slice(&sessionid.to_le_bytes());
    out.extend_from_slice(&paylen.to_le_bytes());
    out.extend_from_slice(&msgcount.to_le_bytes());
    out.extend_from_slice(&streamoffset.to_le_bytes());
    out.extend_from_slice(&firstseq.to_le_bytes());
    out.extend_from_slice(&sendtime.to_le_bytes());
    out.extend_from_slice(msg_body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

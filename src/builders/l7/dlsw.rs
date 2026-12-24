//! Data Link SWitching (`dlsw`) wire payload builder.
//!
//! Standard: RFC 1795 / RFC 2166 (DLSw v1/v2).

use alloc::vec::Vec;

use crate::ast::DlswSpec;
use crate::builders::WireContext;

/// Builds a `dlsw` wire payload from `spec` and `payload_bytes`.
pub fn build_dlsw_payload(
    _ctx: &WireContext<'_>,
    spec: &DlswSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(49);
    let hdrlen = if spec.hdrlen == Some(16) { 16u8 } else { 72u8 };
    let msg_len = u16::try_from(payload_bytes.len()).unwrap_or(u16::MAX);
    let remotedlc = spec.remotedlc.unwrap_or(0);
    let remotedlcpid = spec.remotedlcpid.unwrap_or(0);
    let msgtype = spec.msgtype.unwrap_or(0);
    let flowctrl = spec.flowctrl.unwrap_or(0);

    let mut body = Vec::with_capacity(usize::from(hdrlen) + payload_bytes.len());
    body.resize(usize::from(hdrlen), 0u8);
    body[0] = version;
    body[1] = hdrlen;
    body[2..4].copy_from_slice(&msg_len.to_be_bytes());
    body[4..8].copy_from_slice(&remotedlc.to_be_bytes());
    body[8..12].copy_from_slice(&remotedlcpid.to_be_bytes());
    body[14] = msgtype;
    body[15] = flowctrl;

    if hdrlen == 72 {
        body[16] = spec.protoid.unwrap_or(0);
        body[17] = spec.hdrnum.unwrap_or(0);
        body[20] = spec.largestframe.unwrap_or(0);
        body[21] = spec.sspflags.unwrap_or(0);
        body[22] = spec.priority.unwrap_or(0) & 0x07;
        body[24..30].copy_from_slice(&spec.targetmac.unwrap_or([0u8; 6]));
        body[30..36].copy_from_slice(&spec.originmac.unwrap_or([0u8; 6]));
        body[36] = spec.originsap.unwrap_or(0);
        body[37] = spec.targetsap.unwrap_or(0);
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

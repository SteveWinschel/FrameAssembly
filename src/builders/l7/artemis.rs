//! Apache ActiveMQ Artemis Core Protocol (`artemis`) wire builder.
//!
//! Standard: Apache ActiveMQ Artemis Core Wire Protocol (TCP 5445).

use crate::ast::ArtemisSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `artemis` wire payload from `spec` and `payload_bytes`.
pub fn build_artemis_payload(
    _ctx: &WireContext<'_>,
    spec: &ArtemisSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut pkttype = spec.pkttype.unwrap_or(0x47);
    if spec.ping == Some(true) {
        pkttype = 0x47;
    }
    let channelid = spec.channelid.unwrap_or(0);
    let ttlval = spec.ttlval.unwrap_or(0);
    let mut pdu = Vec::with_capacity(64);
    pdu.push(pkttype);
    pdu.extend_from_slice(&channelid.to_be_bytes());
    let has_str = spec.sessionname.is_some()
        || spec.queue.is_some()
        || spec.username.is_some()
        || spec.password.is_some()
        || spec.clientid.is_some();
    if ttlval != 0 || has_str {
        pdu.extend_from_slice(&ttlval.to_be_bytes());
        for opt in [
            spec.sessionname,
            spec.queue,
            spec.username,
            spec.password,
            spec.clientid,
        ] {
            if let Some(s) = opt {
                pdu.push(1);
                pdu.extend_from_slice(&(s.len() as u16).to_be_bytes());
                pdu.extend_from_slice(s.as_bytes());
            } else if has_str {
                pdu.push(0);
            }
        }
    }
    let length = spec.length.unwrap_or(pdu.len() as u32);
    let mut body = Vec::with_capacity(4 + pdu.len() + payload_bytes.len());
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(&pdu);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

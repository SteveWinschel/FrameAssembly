//! Wi-Fi Device Provisioning Protocol (`dpp`) wire payload builder.
//!
//! Standard: Wi-Fi Alliance Easy Connect / DPP TCP (port 7871).

use alloc::vec::Vec;

use crate::ast::DppSpec;
use crate::builders::WireContext;

/// Builds a `dpp` wire payload from `spec` and `payload_bytes`.
pub fn build_dpp_payload(
    _ctx: &WireContext<'_>,
    spec: &DppSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let actiontype = spec.actiontype.unwrap_or(0);
    let status = spec.status.unwrap_or(0);
    let transid = spec.transid.unwrap_or(0);
    let protocolver = spec.protocolver.unwrap_or(2);
    let capabilities = spec.capabilities.unwrap_or(0);
    let opclass = spec.opclass.unwrap_or(0);
    let channel = spec.channel.unwrap_or(0);
    let group = spec.group.unwrap_or(19);
    let codeid = spec.codeid.unwrap_or("");
    let attrs = spec.attrs.as_deref().unwrap_or(&[]);

    let extended = status != 0
        || transid != 0
        || protocolver != 2
        || capabilities != 0
        || opclass != 0
        || channel != 0
        || group != 19
        || !codeid.is_empty()
        || !attrs.is_empty();

    let mut pdu = Vec::with_capacity(16 + codeid.len() + attrs.len());
    pdu.push(actiontype);
    if extended {
        let cid_bytes = codeid.as_bytes();
        let cid_len = u16::try_from(cid_bytes.len()).unwrap_or(u16::MAX);
        pdu.push(status);
        pdu.push(transid);
        pdu.push(protocolver);
        pdu.push(capabilities);
        pdu.push(opclass);
        pdu.push(channel);
        pdu.extend_from_slice(&group.to_be_bytes());
        pdu.extend_from_slice(&cid_len.to_be_bytes());
        pdu.extend_from_slice(&cid_bytes[..usize::from(cid_len)]);
        pdu.extend_from_slice(attrs);
    }

    let pdu_len = u32::try_from(pdu.len()).unwrap_or(u32::MAX);
    let mut body = Vec::with_capacity(4 + pdu.len() + payload_bytes.len());
    body.extend_from_slice(&pdu_len.to_be_bytes());
    body.extend_from_slice(&pdu);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

//! Elasticsearch Binary Transport (`elasticsearch`) wire payload builder.
//!
//! Standard: Elasticsearch Transport Protocol v6+ (TCP 9300).

use alloc::vec::Vec;

use crate::ast::ElasticsearchSpec;
use crate::builders::WireContext;

/// Default encoded Elasticsearch version (`6.3.0`).
pub(crate) const DEFAULT_VERSION: u32 = 6_030_000;

/// Appends a tagged UTF-8 context header TLV when `value` is non-empty.
fn push_attr(out: &mut Vec<u8>, tag: u8, value: &str) {
    if !value.is_empty() {
        let bytes = value.as_bytes();
        let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes[..usize::from(len)]);
    }
}

/// Builds an `elasticsearch` wire payload from `spec` and `payload_bytes`.
pub fn build_elasticsearch_payload(
    _ctx: &WireContext<'_>,
    spec: &ElasticsearchSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let reqid = spec.reqid.unwrap_or(1);
    let isresponse = spec.isresponse.unwrap_or(false);
    let iserror = spec.iserror.unwrap_or(false);
    let statusflags =
        spec.statusflags.unwrap_or(0) | u8::from(isresponse) | (u8::from(iserror) << 1);
    let version = spec.version.unwrap_or(DEFAULT_VERSION);
    let extra = spec.body.as_deref().unwrap_or(&[]);

    let mut attrs = Vec::new();
    push_attr(&mut attrs, 1, spec.clustername.unwrap_or(""));
    push_attr(&mut attrs, 2, spec.nodename.unwrap_or(""));
    push_attr(&mut attrs, 3, spec.nodeid.unwrap_or(""));
    push_attr(&mut attrs, 4, spec.action.unwrap_or(""));

    if attrs.is_empty()
        && let Some(explicit_len) = spec.hdrlen
        && explicit_len > 0
    {
        let padded = usize::try_from(explicit_len).unwrap_or(0).min(4096);
        attrs.resize(padded, 0u8);
    }

    let hdrlen = u32::try_from(attrs.len()).unwrap_or(u32::MAX);
    let msg_len = u32::try_from(17 + attrs.len() + extra.len()).unwrap_or(u32::MAX);

    let mut body = Vec::with_capacity(23 + attrs.len() + extra.len() + payload_bytes.len());
    body.extend_from_slice(b"ES");
    body.extend_from_slice(&msg_len.to_be_bytes());
    body.extend_from_slice(&reqid.to_be_bytes());
    body.push(statusflags);
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&hdrlen.to_be_bytes());
    body.extend_from_slice(&attrs);
    body.extend_from_slice(extra);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

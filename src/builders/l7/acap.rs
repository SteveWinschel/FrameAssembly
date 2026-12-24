//! Application Configuration Access Protocol (ACAP) (`acap`) wire builder.
//!
//! Standard: RFC 2244.

use crate::ast::AcapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default zero-modifier `acap` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x2a, 0x20, 0x41, 0x43, 0x41, 0x50, 0x20, 0x28, 0x49, 0x4d, 0x50, 0x4c, 0x45, 0x4d, 0x45, 0x4e,
    0x54, 0x41, 0x54, 0x49, 0x4f, 0x4e, 0x20, 0x22, 0x54, 0x65, 0x73, 0x74, 0x22, 0x29, 0x0d, 0x0a,
];

/// Builds a `acap` wire payload from `spec` and `payload_bytes`.
pub fn build_acap_payload(
    _ctx: &WireContext<'_>,
    spec: &AcapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut cmd = spec.command.unwrap_or("ACAP");
    if spec.capability == Some(true) {
        cmd = "CAPABILITY";
    }
    if spec.login == Some(true) {
        cmd = "LOGIN";
    }
    if spec.logout == Some(true) {
        cmd = "LOGOUT";
    }
    if spec.noop == Some(true) {
        cmd = "NOOP";
    }
    if spec.search == Some(true) {
        cmd = "SEARCH";
    }
    if spec.store == Some(true) {
        cmd = "STORE";
    }
    let tag = spec.tag.unwrap_or("*");
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    if spec.tag.is_none()
        && spec.command.is_none()
        && spec.capability.is_none()
        && spec.login.is_none()
        && spec.logout.is_none()
        && spec.noop.is_none()
        && spec.search.is_none()
        && spec.store.is_none()
        && spec.dataset.is_none()
        && spec.entry.is_none()
        && spec.attr.is_none()
        && spec.text.is_none()
    {
        body.extend_from_slice(DEFAULT_BODY);
    } else {
        body.extend_from_slice(tag.as_bytes());
        body.push(b' ');
        body.extend_from_slice(cmd.as_bytes());
        if let Some(ds) = spec.dataset {
            body.push(b' ');
            body.extend_from_slice(ds.as_bytes());
        }
        if let Some(en) = spec.entry {
            body.push(b' ');
            body.extend_from_slice(en.as_bytes());
        }
        if let Some(at) = spec.attr {
            body.push(b' ');
            body.extend_from_slice(at.as_bytes());
        }
        if let Some(tx) = spec.text {
            body.extend_from_slice(b" \"");
            body.extend_from_slice(tx.as_bytes());
            body.push(b'"');
        }
        body.extend_from_slice(b"\r\n");
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

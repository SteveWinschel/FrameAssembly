//! Ceph Messenger v1 Protocol (`ceph`) Layer 7 wire payload builder.
//!
//! Standard: Ceph msgr1 Monitor/OSD Wire Protocol (TCP 6789/6800+).

use alloc::vec::Vec;

use crate::ast::CephSpec;
use crate::builders::WireContext;

/// Default Ceph msgr1 banner string (`"ceph v027\n"`).
pub(crate) const DEFAULT_BANNER: &str = "ceph v027\n";

/// Default 128-byte zero `entity_addr_t` buffer.
pub(crate) const DEFAULT_ADDR: &[u8] = &[0x00; 128];

/// Copies up to 128 bytes of `src` into a zero-padded 128-byte buffer.
fn pad_128(out: &mut Vec<u8>, src: &[u8]) {
    let mut buf = [0u8; 128];
    let n = src.len().min(128);
    if let Some(s) = src.get(..n)
        && let Some(d) = buf.get_mut(..n)
    {
        d.copy_from_slice(s);
    }
    out.extend_from_slice(&buf);
}

/// Builds a `ceph` wire payload from `spec` and `payload_bytes`.
pub fn build_ceph_payload(
    _ctx: &WireContext<'_>,
    spec: &CephSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let banner = spec.banner.unwrap_or(DEFAULT_BANNER).as_bytes();
    let blen = banner.len().min(32);
    let has_connect = spec.tag.is_some()
        || spec.nodeid.is_some()
        || spec.nodetype.is_some()
        || spec.nonce.is_some()
        || spec.connectseq.is_some()
        || spec.globalseq.is_some()
        || spec.features.is_some()
        || spec.hosttype.is_some();

    let mut out =
        Vec::with_capacity(blen + 256 + if has_connect { 34 } else { 0 } + payload_bytes.len());
    if let Some(b) = banner.get(..blen) {
        out.extend_from_slice(b);
    }
    pad_128(&mut out, spec.serveraddr.as_deref().unwrap_or(DEFAULT_ADDR));
    pad_128(&mut out, spec.clientaddr.as_deref().unwrap_or(DEFAULT_ADDR));
    if has_connect {
        out.push(spec.tag.unwrap_or(0));
        out.extend_from_slice(&spec.features.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&spec.hosttype.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&spec.globalseq.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&spec.connectseq.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&spec.nodeid.unwrap_or(0).to_le_bytes());
        out.push(spec.nodetype.unwrap_or(1));
        out.extend_from_slice(&spec.nonce.unwrap_or(0).to_le_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

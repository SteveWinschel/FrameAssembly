//! Apache ZooKeeper Jute Protocol (`zookeeper`) Layer 7 wire payload builder.
//!
//! Standard: Apache ZooKeeper Jute Spec (<https://zookeeper.apache.org/doc/current/zookeeperInternals.html>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::ZookeeperSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zookeeper` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x2D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x75, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Default 16-byte zero password preserved in `DEFAULT_BODY`.
const DEFAULT_PASSWD: &[u8] = &[0u8; 16];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `zookeeper` wire payload from `spec` and `payload_bytes`.
pub fn build_zookeeper_payload(
    _ctx: &WireContext<'_>,
    spec: &ZookeeperSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZookeeperSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut inner = Vec::with_capacity(64);
    let is_request = spec.xid.is_some() || spec.opcode.is_some() || spec.path.is_some();
    if is_request {
        let default_op = if spec.path.is_some() { 4 } else { 11 };
        inner.extend_from_slice(&spec.xid.unwrap_or(42).to_be_bytes());
        inner.extend_from_slice(&spec.opcode.unwrap_or(default_op).to_be_bytes());
        if let Some(path) = spec.path.map(dec) {
            inner.extend_from_slice(&u32::try_from(path.len()).unwrap_or(u32::MAX).to_be_bytes());
            inner.extend_from_slice(path.as_bytes());
        }
        if let Some(w) = spec.watch {
            inner.push(u8::from(w));
        }
        if let Some(d) = spec.data.as_deref() {
            inner.extend_from_slice(d);
        }
    } else {
        let data = spec.data.as_deref().unwrap_or(DEFAULT_PASSWD);
        inner.extend_from_slice(&spec.protover.unwrap_or(0).to_be_bytes());
        inner.extend_from_slice(&spec.lastzxid.unwrap_or(0).to_be_bytes());
        inner.extend_from_slice(&spec.timeout.unwrap_or(30_000).to_be_bytes());
        inner.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
        inner.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
        inner.extend_from_slice(data);
        inner.push(u8::from(spec.watch.unwrap_or(false)));
    }

    let pktlen = spec
        .pktlen
        .unwrap_or_else(|| u32::try_from(inner.len()).unwrap_or(u32::MAX));
    let mut out = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&pktlen.to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}

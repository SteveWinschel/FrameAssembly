//! JGroups Cluster Messaging Protocol (`jgroups`) Layer 7 wire payload builder.
//!
//! Standard: JGroups Wire Format Spec (<http://www.jgroups.org/manual5/index.html>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::JgroupsSpec;
use crate::builders::WireContext;

/// Builds a `jgroups` wire payload from `spec` and `payload_bytes`.
pub fn build_jgroups_payload(
    _ctx: &WireContext<'_>,
    spec: &JgroupsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let jgver = spec.jgver.unwrap_or(0x0503);
    let flags = spec.flags.unwrap_or(0x02);
    let msgcount = spec.msgcount.unwrap_or(1);
    let hdrid = spec.hdrid.unwrap_or(0);
    let mut uuid = [0u8; 16];
    if let Some(src) = spec.srcuuid.as_deref() {
        let n = src.len().min(16);
        uuid[..n].copy_from_slice(&src[..n]);
    }
    let cluster = spec
        .cluster
        .map(|raw| crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)));
    let cluster_bytes = cluster.as_deref().map_or(&[][..], str::as_bytes);
    let cluster_len = cluster_bytes.len().min(255);
    let body = spec.body.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(25 + cluster_len + body.len() + payload_bytes.len());
    out.extend_from_slice(&jgver.to_be_bytes());
    out.push(flags);
    out.extend_from_slice(&msgcount.to_be_bytes());
    out.extend_from_slice(&hdrid.to_be_bytes());
    out.extend_from_slice(&uuid);
    out.push(u8::try_from(cluster_len).unwrap_or(255));
    out.extend_from_slice(&cluster_bytes[..cluster_len]);
    if body.is_empty() {
        if cluster_len == 0 {
            out.push(0);
        }
    } else {
        out.extend_from_slice(body);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

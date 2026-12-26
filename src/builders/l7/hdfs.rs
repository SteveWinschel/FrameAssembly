//! Apache Hadoop HDFS RPC (`hdfs`) Layer 7 wire payload builder.
//!
//! Standard: Apache Hadoop IPC / HDFS NameNode RPC Protocol (TCP 8020).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::HdfsSpec;
use crate::builders::WireContext;

/// Appends a 1-byte length-prefixed UTF-8 string (clamped to 255 bytes).
fn push_lstr(out: &mut Vec<u8>, raw: Option<&str>) {
    if let Some(text) = raw {
        let dec = crate::parser::unescape_string(text).unwrap_or_else(|_| String::from(text));
        let bytes = dec.as_bytes();
        let len = bytes.len().min(255);
        out.push(u8::try_from(len).unwrap_or(255));
        out.extend_from_slice(&bytes[..len]);
    } else {
        out.push(0);
    }
}

/// Builds an `hdfs` wire payload from `spec` and `payload_bytes`.
pub fn build_hdfs_payload(
    _ctx: &WireContext<'_>,
    spec: &HdfsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(4);
    let authtype = spec.authtype.unwrap_or(0);
    let has_ext = spec.seqno.is_some()
        || spec.method.is_some()
        || spec.filename.is_some()
        || spec.owner.is_some()
        || spec.group.is_some()
        || spec.blocksize.is_some()
        || spec.replication.is_some()
        || spec.hostname.is_some();

    if !has_ext {
        let mut out = Vec::with_capacity(8 + payload_bytes.len());
        out.extend_from_slice(b"hrpc");
        out.push(version);
        out.push(authtype);
        out.extend_from_slice(&[0u8; 2]);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.extend_from_slice(b"hrpc");
    out.push(version);
    out.push(authtype);
    out.extend_from_slice(&spec.seqno.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.replication.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.blocksize.unwrap_or(0).to_be_bytes());
    push_lstr(&mut out, spec.method);
    push_lstr(&mut out, spec.filename);
    push_lstr(&mut out, spec.owner);
    push_lstr(&mut out, spec.group);
    push_lstr(&mut out, spec.hostname);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

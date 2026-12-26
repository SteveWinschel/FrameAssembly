//! Apache Hadoop HDFS Data Transfer (`hdfsdata`) Layer 7 wire payload builder.
//!
//! Standard: Apache Hadoop HDFS DataTransferProtocol (TCP 50010).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::HdfsdataSpec;
use crate::builders::WireContext;

/// Builds an `hdfsdata` wire payload from `spec` and `payload_bytes`.
pub fn build_hdfsdata_payload(
    _ctx: &WireContext<'_>,
    spec: &HdfsdataSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(17);
    let cmd = spec.cmd.unwrap_or(81);
    let blockid = spec.blockid.unwrap_or(1);
    let genstamp = spec.genstamp.unwrap_or(1);
    let startoffset = spec.startoffset.unwrap_or(0);
    let blocklen = spec.blocklen.unwrap_or(4);
    let clientid = match spec.clientid {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from("cli1"),
    };
    let cid_bytes = clientid.as_bytes();
    let cid_len = cid_bytes.len().min(255);
    let has_tail = spec.status.is_some() || spec.checksumtype.is_some() || spec.chunksize.is_some();

    let mut out =
        Vec::with_capacity(40 + cid_len + if has_tail { 7 } else { 4 } + payload_bytes.len());
    out.extend_from_slice(&version.to_be_bytes());
    out.push(cmd);
    out.extend_from_slice(&blockid.to_be_bytes());
    out.extend_from_slice(&genstamp.to_be_bytes());
    out.extend_from_slice(&startoffset.to_be_bytes());
    out.extend_from_slice(&blocklen.to_be_bytes());
    out.push(u8::try_from(cid_len).unwrap_or(255));
    out.extend_from_slice(&cid_bytes[..cid_len]);
    if has_tail {
        out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
        out.push(spec.checksumtype.unwrap_or(0));
        out.extend_from_slice(&spec.chunksize.unwrap_or(0).to_be_bytes());
    } else {
        out.extend_from_slice(&[0u8; 4]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

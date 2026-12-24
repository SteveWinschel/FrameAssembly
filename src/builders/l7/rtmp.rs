//! Real-Time Messaging Protocol (RTMP) (`rtmp`) wire payload builder.
//!
//! Standard: Adobe RTMP Specification 1.0 (TCP `1935`).

use crate::ast::RtmpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses an RTMP message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "setchunksize" => 1,
        "abort" => 2,
        "ack" => 3,
        "userctrl" => 4,
        "winacksize" => 5,
        "setpeerbw" => 6,
        "audio" => 8,
        "video" => 9,
        "amf0data" => 18,
        "amf0cmd" => 20,
        other => other.parse::<u8>().unwrap_or(1),
    }
}

/// Builds an `rtmp` wire payload from `spec` and `payload_bytes`.
pub fn build_rtmp_payload(
    _ctx: &WireContext<'_>,
    spec: &RtmpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let fmt = spec.fmt.unwrap_or(0) & 0x03;
    let csid = spec.csid.unwrap_or(2) & 0x3F;
    let ts = spec.timestamp.unwrap_or(0) & 0x00FF_FFFF;
    let msgtype = spec.msgtype.map_or(1, parse_msgtype);
    let streamid = spec.streamid.unwrap_or(0);

    let msg_body: Vec<u8> = if let Some(d) = spec.data.as_deref().filter(|b| !b.is_empty()) {
        d.to_vec()
    } else {
        match msgtype {
            1 => (spec.chunksize.unwrap_or(4096) & 0x00FF_FFFF)
                .to_be_bytes()
                .to_vec(),
            2 | 3 => spec.seqno.unwrap_or(0).to_be_bytes().to_vec(),
            5 => spec.winacksize.unwrap_or(2_500_000).to_be_bytes().to_vec(),
            6 => {
                let mut v = Vec::with_capacity(5);
                v.extend_from_slice(&spec.winacksize.unwrap_or(2_500_000).to_be_bytes());
                v.push(spec.limittype.unwrap_or(2));
                v
            }
            _ => alloc::vec![0u8; 4],
        }
    };

    let mut out = Vec::with_capacity(12 + msg_body.len() + payload_bytes.len());
    out.push((fmt << 6) | csid);
    let ts_b = ts.to_be_bytes();
    out.extend_from_slice(&ts_b[1..4]);
    let len_b = (msg_body.len().min(0x00FF_FFFF) as u32).to_be_bytes();
    out.extend_from_slice(&len_b[1..4]);
    out.push(msgtype);
    out.extend_from_slice(&streamid.to_le_bytes());
    out.extend_from_slice(&msg_body);
    out.extend_from_slice(payload_bytes);
    out
}

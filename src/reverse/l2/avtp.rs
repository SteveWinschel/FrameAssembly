//! IEEE 1722 Audio Video Transport Protocol (`avtp`, EtherType `0x22F0`) Layer 2 decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 1722 Audio Video
//! Transport Protocol (`avtp`) frames carried over Ethernet II (`EtherType = 0x22F0`). It
//! dispatches across AVTP subtypes (`aaf` `0x02`, `iec61883` `0x00`, `cvf` `0x03`, `ntcf`
//! `0x82`, `tscfa` `0x05`, and `maap` `0xFE`), recovers `streamid`, `seqnum`, and `avtptime`,
//! and elides synthetic stream stubs for clean roundtrip parity.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l2::avtp::{
    DEFAULT_AVTP_AAF_STUB, DEFAULT_AVTP_CIP_HDR, DEFAULT_AVTP_IEC_STUB, DEFAULT_AVTP_JPEG_HDR,
    DEFAULT_AVTP_JPEG_STUB,
};
use crate::reverse::{ProtocolDissection, be_u16, be_u32, be_u64, push_hex, push_if, sd};

/// Decompiles an IEEE 1722 `avtp` Ethernet payload (`EtherType = 0x22F0`) into `.frasm`.
pub(crate) fn dissect_avtp(bytes: &[u8]) -> Option<ProtocolDissection> {
    if bytes.len() < 12 {
        return None;
    }
    let subtype = *bytes.first()?;

    let (kw, stream_id, seq_num, avtp_time, has_seq, has_time, residual): (
        &str,
        u64,
        u8,
        u32,
        bool,
        bool,
        Vec<u8>,
    ) = match subtype {
        0x02 => {
            if bytes.len() < 24 {
                return None;
            }
            let seq = *bytes.get(2)?;
            let stream_id = be_u64(bytes, 4);
            let timestamp = be_u32(bytes, 12);
            let data_len = usize::from(be_u16(bytes, 20));
            let body = bytes.get(24..)?;
            let payload = if data_len == 4 && body == DEFAULT_AVTP_AAF_STUB {
                Vec::new()
            } else {
                body.to_vec()
            };
            ("", stream_id, seq, timestamp, true, true, payload)
        }
        0x00 => {
            if bytes.len() < 24 {
                return None;
            }
            let seq = *bytes.get(2)?;
            let stream_id = be_u64(bytes, 4);
            let timestamp = be_u32(bytes, 12);
            let payload = if bytes.get(24..32) == Some(DEFAULT_AVTP_CIP_HDR.as_slice()) {
                let tail = bytes.get(32..)?;
                if tail == DEFAULT_AVTP_IEC_STUB {
                    Vec::new()
                } else {
                    tail.to_vec()
                }
            } else {
                bytes.get(24..)?.to_vec()
            };
            (" iec61883", stream_id, seq, timestamp, true, true, payload)
        }
        0x03 => {
            if bytes.len() < 24 {
                return None;
            }
            let seq = *bytes.get(2)?;
            let stream_id = be_u64(bytes, 4);
            let timestamp = be_u32(bytes, 12);
            let payload = if bytes.get(24..32) == Some(DEFAULT_AVTP_JPEG_HDR.as_slice()) {
                let tail = bytes.get(32..)?;
                if tail == DEFAULT_AVTP_JPEG_STUB {
                    Vec::new()
                } else {
                    tail.to_vec()
                }
            } else {
                bytes.get(24..)?.to_vec()
            };
            (" cvf", stream_id, seq, timestamp, true, true, payload)
        }
        0x82 => {
            let seq = *bytes.get(3)?;
            let stream_id = be_u64(bytes, 4);
            (
                " ntcf",
                stream_id,
                seq,
                0,
                true,
                false,
                bytes.get(12..)?.to_vec(),
            )
        }
        0x05 => {
            if bytes.len() < 24 {
                return None;
            }
            let seq = *bytes.get(2)?;
            let stream_id = be_u64(bytes, 4);
            let timestamp = be_u32(bytes, 12);
            (
                " tscfa",
                stream_id,
                seq,
                timestamp,
                true,
                true,
                bytes.get(24..)?.to_vec(),
            )
        }
        0xFE => {
            if bytes.len() < 28 {
                return None;
            }
            let stream_id = be_u64(bytes, 4);
            (
                " maap",
                stream_id,
                1,
                0,
                false,
                false,
                bytes.get(28..)?.to_vec(),
            )
        }
        _ => return None,
    };

    let mut tokens = String::from("avtp");
    tokens.push_str(kw);
    if stream_id != 1 {
        push_hex(&mut tokens, "streamid", stream_id, 1, 16);
    }
    if has_seq {
        push_if(&mut tokens, "seqnum", seq_num, 1);
    }
    if has_time {
        push_if(&mut tokens, "avtptime", avtp_time, 0);
    }

    Some(sd(Protocol::Avtp, tokens, residual))
}

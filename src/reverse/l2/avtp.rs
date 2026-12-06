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
pub(crate) fn dissect_avtp(b: &[u8]) -> Option<ProtocolDissection> {
    if b.len() < 12 {
        return None;
    }
    let subtype = *b.first()?;

    let (kw, stream_id, seq_num, avtp_time, has_seq, has_time, rem): (
        &str,
        u64,
        u8,
        u32,
        bool,
        bool,
        Vec<u8>,
    ) = match subtype {
        0x02 => {
            if b.len() < 24 {
                return None;
            }
            let seq = *b.get(2)?;
            let sid = be_u64(b, 4);
            let ts = be_u32(b, 12);
            let dlen = usize::from(be_u16(b, 20));
            let body = b.get(24..)?;
            let res = if dlen == 4 && body == DEFAULT_AVTP_AAF_STUB {
                Vec::new()
            } else {
                body.to_vec()
            };
            ("", sid, seq, ts, true, true, res)
        }
        0x00 => {
            if b.len() < 24 {
                return None;
            }
            let seq = *b.get(2)?;
            let sid = be_u64(b, 4);
            let ts = be_u32(b, 12);
            let res = if b.get(24..32) == Some(DEFAULT_AVTP_CIP_HDR.as_slice()) {
                let tail = b.get(32..)?;
                if tail == DEFAULT_AVTP_IEC_STUB {
                    Vec::new()
                } else {
                    tail.to_vec()
                }
            } else {
                b.get(24..)?.to_vec()
            };
            (" iec61883", sid, seq, ts, true, true, res)
        }
        0x03 => {
            if b.len() < 24 {
                return None;
            }
            let seq = *b.get(2)?;
            let sid = be_u64(b, 4);
            let ts = be_u32(b, 12);
            let res = if b.get(24..32) == Some(DEFAULT_AVTP_JPEG_HDR.as_slice()) {
                let tail = b.get(32..)?;
                if tail == DEFAULT_AVTP_JPEG_STUB {
                    Vec::new()
                } else {
                    tail.to_vec()
                }
            } else {
                b.get(24..)?.to_vec()
            };
            (" cvf", sid, seq, ts, true, true, res)
        }
        0x82 => {
            let seq = *b.get(3)?;
            let sid = be_u64(b, 4);
            (" ntcf", sid, seq, 0, true, false, b.get(12..)?.to_vec())
        }
        0x05 => {
            if b.len() < 24 {
                return None;
            }
            let seq = *b.get(2)?;
            let sid = be_u64(b, 4);
            let ts = be_u32(b, 12);
            (" tscfa", sid, seq, ts, true, true, b.get(24..)?.to_vec())
        }
        0xFE => {
            if b.len() < 28 {
                return None;
            }
            let sid = be_u64(b, 4);
            (" maap", sid, 1, 0, false, false, b.get(28..)?.to_vec())
        }
        _ => return None,
    };

    let mut t = String::from("avtp");
    t.push_str(kw);
    if stream_id != 1 {
        push_hex(&mut t, "streamid", stream_id, 1, 16);
    }
    if has_seq {
        push_if(&mut t, "seqnum", seq_num, 1);
    }
    if has_time {
        push_if(&mut t, "avtptime", avtp_time, 0);
    }

    Some(sd(Protocol::Avtp, t, rem))
}

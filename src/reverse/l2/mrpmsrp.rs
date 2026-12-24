//! IEEE 802.1Qat Multiple Stream Reservation Protocol (`mrpmsrp`) reverse decompiler.
//!
//! Standard: IEEE 802.1Qat-2010 / IEEE 802.1Q.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `mrpmsrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mrpmsrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let version = *payload.first()?;
    let attrtype = *payload.get(1)?;
    let attrlen = *payload.get(2)?;
    let listlen = c_be_u16(payload, 3)?;
    let vh = c_be_u16(payload, 5)?;
    let leaveall = ((vh >> 13) & 0x07) as u8;
    let numvals = vh & 0x1FFF;
    let mut tokens = String::from("mrpmsrp");
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "attrtype", attrtype, 4);
    let def_attrlen = match attrtype {
        1 | 2 => 25u8,
        3 => 8u8,
        _ => 4u8,
    };
    push_if(&mut tokens, "attrlen", attrlen, def_attrlen);
    match attrtype {
        1 | 2 => {
            if payload.len() < 33 {
                return None;
            }
            let streamid = c_be_u64(payload, 7)?;
            let d = payload.get(15..21)?;
            let dstaddr = [d[0], d[1], d[2], d[3], d[4], d[5]];
            let srvid = c_be_u16(payload, 21)?;
            let framesize = c_be_u16(payload, 23)?;
            let interval = c_be_u16(payload, 25)?;
            let srclassprio = (*payload.get(27)? >> 5) & 0x07;
            let accumlat = c_be_u32(payload, 28)?;
            let e1 = *payload.get(32)? / 36;
            push_if(&mut tokens, "listlen", listlen, 30);
            push_if(&mut tokens, "leaveall", leaveall, 0);
            push_if(&mut tokens, "numvals", numvals, 1);
            push_hex(&mut tokens, "streamid", streamid, 0, 16);
            push_mac_if(
                &mut tokens,
                "dstaddr",
                dstaddr,
                [0x91, 0xE0, 0xF0, 0x00, 0x00, 0x01],
            );
            push_if(&mut tokens, "srvid", srvid, 2);
            push_if(&mut tokens, "framesize", framesize, 128);
            push_if(&mut tokens, "interval", interval, 1);
            push_if(&mut tokens, "srclassprio", srclassprio, 2);
            push_if(&mut tokens, "accumlat", accumlat, 0);
            push_if(&mut tokens, "event1", e1, 1);
        }
        3 => {
            if payload.len() < 16 {
                return None;
            }
            let streamid = c_be_u64(payload, 7)?;
            let e1 = *payload.get(15)? / 36;
            push_if(&mut tokens, "listlen", listlen, 13);
            push_if(&mut tokens, "leaveall", leaveall, 0);
            push_if(&mut tokens, "numvals", numvals, 1);
            push_hex(&mut tokens, "streamid", streamid, 0, 16);
            push_if(&mut tokens, "event1", e1, 1);
        }
        _ => {
            let srclassid = *payload.get(7)?;
            let srclassprio = *payload.get(8)?;
            let srvid = c_be_u16(payload, 9)?;
            let e1 = *payload.get(11)? / 36;
            push_if(&mut tokens, "listlen", listlen, 10);
            push_if(&mut tokens, "leaveall", leaveall, 0);
            push_if(&mut tokens, "numvals", numvals, 1);
            push_if(&mut tokens, "srclassid", srclassid, 6);
            push_if(&mut tokens, "srclassprio", srclassprio, 2);
            push_if(&mut tokens, "srvid", srvid, 2);
            push_if(&mut tokens, "event1", e1, 1);
        }
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Mrpmsrp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}

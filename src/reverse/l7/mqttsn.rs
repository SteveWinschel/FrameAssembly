//! MQTT for Sensor Networks (MQTT-SN) (`mqttsn`) reverse decompiler.
//!
//! Standard: OASIS / IBM MQTT-SN Protocol Specification v1.2.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `mqttsn` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mqttsn(payload: &[u8]) -> Option<ProtocolDissection> {
    let b0 = *payload.first()?;
    let (pkt_len, hdr_len) = if b0 == 0x01 {
        let len = usize::from(c_be_u16(payload, 1)?);
        if len < 4 {
            return None;
        }
        (len, 3usize)
    } else {
        if b0 < 2 {
            return None;
        }
        (usize::from(b0), 1usize)
    };
    let pkt = payload.get(..pkt_len)?;
    let msgtype = *pkt.get(hdr_len)?;
    let rest = pkt.get(hdr_len.checked_add(1)?..)?;
    let mut t = String::from("mqttsn");
    push_if(&mut t, "msgtype", msgtype, 0x00);
    match msgtype {
        0x00 => {
            if rest.len() != 3 {
                return None;
            }
            push_if(&mut t, "gwid", *rest.first()?, 1);
            push_if(&mut t, "duration", c_be_u16(rest, 1)?, 60);
        }
        0x01 => {
            if rest.len() != 1 {
                return None;
            }
            push_if(&mut t, "gwid", *rest.first()?, 1);
        }
        0x04 => {
            if rest.len() < 4 {
                return None;
            }
            push_if(&mut t, "flags", *rest.first()?, 0);
            push_if(&mut t, "protoid", *rest.get(1)?, 1);
            push_if(&mut t, "duration", c_be_u16(rest, 2)?, 60);
            let cid = is_printable_ascii_str(rest.get(4..)?)?;
            push_str_if(&mut t, "clientid", cid, "");
        }
        0x05 => {
            if rest.len() != 1 {
                return None;
            }
            push_if(&mut t, "returncode", *rest.first()?, 0);
        }
        0x0A => {
            if rest.len() < 4 {
                return None;
            }
            push_if(&mut t, "topicid", c_be_u16(rest, 0)?, 0);
            push_if(&mut t, "msgid", c_be_u16(rest, 2)?, 0);
            let topic = is_printable_ascii_str(rest.get(4..)?)?;
            push_str_if(&mut t, "topic", topic, "");
        }
        0x0C => {
            if rest.len() != 5 {
                return None;
            }
            push_if(&mut t, "flags", *rest.first()?, 0);
            push_if(&mut t, "topicid", c_be_u16(rest, 1)?, 0);
            push_if(&mut t, "msgid", c_be_u16(rest, 3)?, 0);
        }
        0x0D => {
            if rest.len() != 5 {
                return None;
            }
            push_if(&mut t, "topicid", c_be_u16(rest, 0)?, 0);
            push_if(&mut t, "msgid", c_be_u16(rest, 2)?, 0);
            push_if(&mut t, "returncode", *rest.get(4)?, 0);
        }
        0x12 => {
            if rest.len() < 3 {
                return None;
            }
            push_if(&mut t, "flags", *rest.first()?, 0);
            push_if(&mut t, "msgid", c_be_u16(rest, 1)?, 0);
            let topic = is_printable_ascii_str(rest.get(3..)?)?;
            push_str_if(&mut t, "topic", topic, "");
        }
        0x16 => {
            let cid = is_printable_ascii_str(rest)?;
            push_str_if(&mut t, "clientid", cid, "");
        }
        _ => {
            if !rest.is_empty() {
                return None;
            }
        }
    }
    Some(sd(Protocol::Mqttsn, t, payload.get(pkt_len..)?.to_vec()))
}

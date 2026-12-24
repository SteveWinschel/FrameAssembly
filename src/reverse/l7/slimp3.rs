//! SliMP3 / Squeezebox Streaming Protocol (`slimp3`) reverse decompiler.
//!
//! Standard: Slim Devices SliMP3 UDP Protocol (UDP 3483 / 1069).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_mac_if, push_str_if};

/// Default SliMP3 player MAC address.
const DEF_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

/// Attempts to dissect a `slimp3` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_slimp3(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let op = *payload.first()?;
    if !matches!(
        op,
        b'h' | b'i' | b'l' | b's' | b'd' | b'a' | b'2' | b'm' | b'D' | b'I' | b'S'
    ) {
        return None;
    }

    if op == b'h' && payload.get(1..18) == Some(&[0u8; 17]) {
        return Some(ProtocolDissection {
            protocol: Protocol::Slimp3,
            tokens: String::from("slimp3"),
            residual_payload: payload.get(18..)?.to_vec(),
            explicit_transport: None,
        });
    }

    let op_name = match op {
        b'i' | b'I' => "ir",
        b'l' => "display",
        b'a' => "ack",
        b's' | b'S' => "stream",
        b'd' | b'D' => "discovery",
        b'2' => "i2c",
        b'm' => "data",
        _ => "hello",
    };

    let mut tokens = String::from("slimp3");
    push_str_if(&mut tokens, "opcode", op_name, "hello");
    let mut consumed = 18usize;

    match op {
        b'i' | b'I' => {
            let irtime = c_be_u32(payload, 2)?;
            let irformat = *payload.get(6)?;
            let ircode = c_be_u32(payload, 8)?;
            let m = payload.get(12..18)?;
            let mac = [m[0], m[1], m[2], m[3], m[4], m[5]];
            push_if(&mut tokens, "irtime", irtime, 0);
            push_if(&mut tokens, "irformat", irformat, 0);
            push_if(&mut tokens, "ircode", ircode, 0);
            push_mac_if(&mut tokens, "macaddr", mac, DEF_MAC);
        }
        b'l' => {
            let txt = core::str::from_utf8(payload.get(18..)?).ok()?;
            push_str_if(&mut tokens, "displaytext", txt, "");
            consumed = payload.len();
        }
        b's' | b'S' => {
            push_if(&mut tokens, "streamctrl", *payload.get(1)?, 0);
        }
        b'm' | b'2' => {
            push_if(&mut tokens, "dataseq", c_be_u16(payload, 2)?, 0);
            push_bytes_if(&mut tokens, "bodyhex", payload.get(18..)?, &[]);
            consumed = payload.len();
        }
        _ => {
            let devid = *payload.get(1)?;
            let rev = *payload.get(2)?;
            let m = payload.get(12..18)?;
            let mac = [m[0], m[1], m[2], m[3], m[4], m[5]];
            push_if(&mut tokens, "deviceid", devid, 1);
            push_if(&mut tokens, "revision", rev, 1);
            push_mac_if(&mut tokens, "macaddr", mac, DEF_MAC);
            push_bytes_if(&mut tokens, "bodyhex", payload.get(18..)?, &[]);
            consumed = payload.len();
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Slimp3,
        tokens,
        residual_payload: payload.get(consumed..)?.to_vec(),
        explicit_transport: None,
    })
}

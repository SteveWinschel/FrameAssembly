//! Parrot AR.Drone AT Control Protocol (`ardrone`) reverse decompiler.
//!
//! Standard: Parrot AR.Drone SDK AT Command Protocol (UDP 5556).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `ardrone` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ardrone(payload: &[u8]) -> Option<ProtocolDissection> {
    let after = payload.strip_prefix(b"AT*")?;
    let cr = after.iter().position(|&b| b == b'\r')?;
    let body = core::str::from_utf8(after.get(..cr)?).ok()?;
    let (cmd, rest) = body.split_once('=')?;
    let mut t = String::from("ardrone");
    push_str_if(&mut t, "command", cmd, "REF");
    match rest.split_once(',') {
        Some((seq_s, arg)) => {
            push_if(&mut t, "seqnum", seq_s.parse::<u32>().ok()?, 1);
            if cmd == "PCMD" {
                let mut parts = arg.split(',');
                if parts.next() == Some("1")
                    && let (Some(r), Some(p), Some(g), Some(y), None) = (
                        parts.next().and_then(|s| s.parse::<i32>().ok()),
                        parts.next().and_then(|s| s.parse::<i32>().ok()),
                        parts.next().and_then(|s| s.parse::<i32>().ok()),
                        parts.next().and_then(|s| s.parse::<i32>().ok()),
                        parts.next(),
                    )
                {
                    push_if(&mut t, "roll", r, 0);
                    push_if(&mut t, "pitch", p, 0);
                    push_if(&mut t, "gaz", g, 0);
                    push_if(&mut t, "yaw", y, 0);
                } else {
                    push_str_if(&mut t, "arg", arg, "290717696");
                }
            } else {
                push_str_if(&mut t, "arg", arg, "290717696");
            }
        }
        None => {
            push_if(&mut t, "seqnum", rest.parse::<u32>().ok()?, 1);
        }
    }
    let end = 3 + cr + 1;
    Some(sd(
        Protocol::Ardrone,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}

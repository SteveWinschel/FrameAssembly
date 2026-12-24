//! Kismet Wireless IDS (`kismet`) reverse decompiler.
//!
//! Standard: Kismet Classic Text Protocol.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `kismet` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_kismet(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let nl = text.find('\n')?;
    let line = text.get(..nl)?;
    let mut tokens = String::from("kismet");
    if let Some(rest) = line.strip_prefix('!') {
        let (id_s, cmd) = rest.split_once(' ')?;
        let cmdid: u32 = id_s.parse().ok()?;
        push_flag_if(&mut tokens, "clientcmd", true);
        push_if(&mut tokens, "cmdid", cmdid, 0);
        push_str_if(&mut tokens, "text", cmd, "CAPABILITY");
    } else {
        let rest = line.strip_prefix('*')?;
        let (tag, body) = rest.split_once(": ")?;
        match tag {
            "KISMET" => push_str_if(&mut tokens, "version", body, "0.0"),
            "TIME" => {
                let epoch: u32 = body.parse().ok()?;
                push_flag_if(&mut tokens, "time", true);
                push_if(&mut tokens, "epoch", epoch, 1_700_000_000);
            }
            "PROTOCOLS" => {
                push_flag_if(&mut tokens, "proto", true);
                push_str_if(&mut tokens, "text", body, "0.0");
            }
            "STATUS" => {
                push_flag_if(&mut tokens, "status", true);
                push_str_if(&mut tokens, "text", body, "0.0");
            }
            other => {
                push_str_if(&mut tokens, "tag", other, "KISMET");
                push_str_if(&mut tokens, "text", body, "0.0");
            }
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Kismet,
        tokens,
        residual_payload: payload.get(nl + 1..)?.to_vec(),
        explicit_transport: None,
    })
}

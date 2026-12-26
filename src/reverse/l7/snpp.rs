//! Simple Network Paging Protocol v3 (SNPP) (`snpp`) reverse decompiler.
//!
//! Standard: RFC 1861 (<https://datatracker.ietf.org/doc/html/rfc1861>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Returns `true` when `cmd` is a known RFC 1861 SNPP command verb.
fn is_snpp_cmd(cmd: &str) -> bool {
    matches!(
        cmd.to_ascii_uppercase().as_str(),
        "PAGE"
            | "MESS"
            | "DATA"
            | "SEND"
            | "RESET"
            | "HOLD"
            | "LEVE"
            | "LEVEL"
            | "ALER"
            | "ALERT"
            | "COVE"
            | "COVER"
            | "QUIT"
    )
}

/// Attempts to dissect a `snpp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_snpp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::snpp::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Snpp,
            tokens: String::from("snpp"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    let text = core::str::from_utf8(payload).ok()?;
    let first_end = text.find("\r\n")?;
    let first_line = text.get(..first_end)?;
    let mut tokens = String::from("snpp");

    if first_line.len() >= 3
        && first_line
            .as_bytes()
            .get(..3)?
            .iter()
            .all(u8::is_ascii_digit)
    {
        let code_str = first_line.get(..3)?;
        let status: u16 = code_str.parse().ok()?;
        let rest = first_line.get(3..)?;
        if !rest.is_empty() && !rest.starts_with(' ') {
            return None;
        }
        let _ = write!(tokens, " status {status}");
        if let Some(reply) = rest.strip_prefix(' ') {
            push_str_if(&mut tokens, "reply", reply, "");
        }
        let residual = text.get(first_end.checked_add(2)?..)?.as_bytes().to_vec();
        return Some(ProtocolDissection {
            protocol: Protocol::Snpp,
            tokens,
            residual_payload: residual,
            explicit_transport: None,
        });
    }

    let mut lines = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text.get(pos..)?.find("\r\n") {
        let line = text.get(pos..pos.checked_add(rel)?)?;
        let (cmd, arg) = match line.split_once(' ') {
            Some((c, a)) => (c, a),
            None => (line, ""),
        };
        if !is_snpp_cmd(cmd) {
            break;
        }
        lines.push((cmd, arg));
        pos = pos.checked_add(rel)?.checked_add(2)?;
    }
    if lines.is_empty() {
        return None;
    }

    let is_tx = lines.len() >= 3
        && lines.first().map(|l| l.0) == Some("PAGE")
        && lines.last().map(|l| l.0) == Some("SEND");
    if is_tx {
        for (cmd, arg) in lines {
            match cmd {
                "PAGE" => push_str_if(&mut tokens, "pagerid", arg, "5550100"),
                "MESS" => push_str_if(&mut tokens, "message", arg, "Alert"),
                "HOLD" => push_str_if(&mut tokens, "holduntil", arg, ""),
                "COVE" | "COVER" => {
                    if let Ok(c) = arg.parse::<u16>() {
                        let _ = write!(tokens, " covcode {c}");
                    }
                }
                "LEVE" | "LEVEL" => {
                    if let Ok(l) = arg.parse::<u8>() {
                        let _ = write!(tokens, " level {l}");
                    }
                }
                "ALER" | "ALERT" => {
                    if let Ok(a) = arg.parse::<u8>() {
                        let _ = write!(tokens, " alert {a}");
                    }
                }
                "SEND" => {}
                _ => return None,
            }
        }
    } else {
        let (cmd, arg) = *lines.first()?;
        pos = first_end.checked_add(2)?;
        push_str_if(&mut tokens, "command", cmd, "");
        match cmd.to_ascii_uppercase().as_str() {
            "PAGE" => push_str_if(&mut tokens, "pagerid", arg, ""),
            "MESS" => push_str_if(&mut tokens, "message", arg, ""),
            "HOLD" => push_str_if(&mut tokens, "holduntil", arg, ""),
            "COVE" | "COVER" => {
                if let Ok(c) = arg.parse::<u16>() {
                    let _ = write!(tokens, " covcode {c}");
                }
            }
            "LEVE" | "LEVEL" => {
                if let Ok(l) = arg.parse::<u8>() {
                    let _ = write!(tokens, " level {l}");
                }
            }
            "ALER" | "ALERT" => {
                if let Ok(a) = arg.parse::<u8>() {
                    let _ = write!(tokens, " alert {a}");
                }
            }
            _ => {}
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Snpp,
        tokens,
        residual_payload: text.get(pos..)?.as_bytes().to_vec(),
        explicit_transport: None,
    })
}

//! ManageSieve Mail Filter Management (`sieve`) reverse decompiler.
//!
//! Standard: RFC 5804 (<https://datatracker.ietf.org/doc/html/rfc5804>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Returns `true` when `cmd` is a recognized RFC 5804 ManageSieve command keyword.
fn is_sieve_cmd(cmd: &str) -> bool {
    matches!(
        cmd.to_ascii_uppercase().as_str(),
        "CAPABILITY"
            | "STARTTLS"
            | "AUTHENTICATE"
            | "LISTSCRIPTS"
            | "GETSCRIPT"
            | "PUTSCRIPT"
            | "SETACTIVE"
            | "DELETESCRIPT"
            | "CHECKSCRIPT"
            | "RENAMESCRIPT"
            | "NOOP"
            | "LOGOUT"
    )
}

/// Strips surrounding double quotes from a ManageSieve quoted string.
fn unquote(s: &str) -> Option<&str> {
    s.strip_prefix('"')?.strip_suffix('"')
}

/// Attempts to dissect a `sieve` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sieve(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let mut tokens = String::from("sieve");
    let mut rest = text;

    if rest.starts_with('"') {
        let end_line = rest.find("\r\n")?;
        let cap = unquote(rest.get(..end_line)?)?;
        push_str_if(&mut tokens, "capability", cap, "");
        rest = rest.get(end_line.checked_add(2)?..)?;
        if rest.is_empty() {
            return Some(ProtocolDissection {
                protocol: Protocol::Sieve,
                tokens,
                residual_payload: Vec::new(),
                explicit_transport: None,
            });
        }
    }

    let line_end = rest.find("\r\n")?;
    let line = rest.get(..line_end)?;
    let after = rest.get(line_end.checked_add(2)?..)?;
    let (word, args) = match line.split_once(' ') {
        Some((w, a)) => (w, a),
        None => (line, ""),
    };

    if matches!(word, "OK" | "NO" | "BYE") {
        push_str_if(&mut tokens, "status", word, "");
        let mut r = args.trim();
        if let Some(after_open) = r.strip_prefix('(')
            && let Some(close) = after_open.find(')')
        {
            push_str_if(&mut tokens, "respcode", after_open.get(..close)?, "");
            r = after_open.get(close.checked_add(1)?..)?.trim();
        }
        if let Some(msg) = unquote(r) {
            push_str_if(&mut tokens, "msg", msg, "");
        }
        return Some(ProtocolDissection {
            protocol: Protocol::Sieve,
            tokens,
            residual_payload: after.as_bytes().to_vec(),
            explicit_transport: None,
        });
    }

    if !is_sieve_cmd(word) {
        return None;
    }
    push_str_if(&mut tokens, "command", word, "CAPABILITY");
    let mut residual = after.as_bytes();
    if word.eq_ignore_ascii_case("AUTHENTICATE") {
        let mut parts = args.splitn(2, ' ');
        if let Some(m) = parts.next().and_then(unquote) {
            push_str_if(&mut tokens, "mechanism", m, "");
        }
        if let Some(ad) = parts.next().and_then(unquote) {
            push_str_if(&mut tokens, "authdata", ad, "");
        }
    } else if word.eq_ignore_ascii_case("PUTSCRIPT") {
        let mut parts = args.splitn(2, ' ');
        if let Some(n) = parts.next().and_then(unquote) {
            push_str_if(&mut tokens, "scriptname", n, "");
        }
        if let Some(lit) = parts.next()
            && let Some(len_s) = lit.strip_prefix('{').and_then(|s| s.strip_suffix("+}"))
            && let Ok(n) = len_s.parse::<usize>()
        {
            let script = after.get(..n)?;
            push_str_if(&mut tokens, "script", script, "");
            let next = after.get(n..)?;
            residual = next.strip_prefix("\r\n").unwrap_or(next).as_bytes();
        }
    } else if word.eq_ignore_ascii_case("CHECKSCRIPT") {
        if let Some(len_s) = args.strip_prefix('{').and_then(|s| s.strip_suffix("+}"))
            && let Ok(n) = len_s.parse::<usize>()
        {
            let script = after.get(..n)?;
            push_str_if(&mut tokens, "script", script, "");
            let next = after.get(n..)?;
            residual = next.strip_prefix("\r\n").unwrap_or(next).as_bytes();
        }
    } else if let Some(n) = unquote(args) {
        push_str_if(&mut tokens, "scriptname", n, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Sieve,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}

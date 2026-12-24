//! Git Smart Protocol (git://) (`git`) reverse decompiler.
//!
//! Standard: Git Pack Protocol / pkt-line (IANA TCP 9418).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `git` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_git(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let prefix = core::str::from_utf8(payload.get(0..4)?).ok()?;
    let mut tokens = String::from("git");
    if prefix == "0000" {
        push_flag_if(&mut tokens, "flush", true);
        return Some(ProtocolDissection {
            protocol: Protocol::Git,
            tokens,
            residual_payload: payload.get(4..)?.to_vec(),
            explicit_transport: None,
        });
    }
    if prefix == "0001" {
        push_flag_if(&mut tokens, "delim", true);
        return Some(ProtocolDissection {
            protocol: Protocol::Git,
            tokens,
            residual_payload: payload.get(4..)?.to_vec(),
            explicit_transport: None,
        });
    }
    if prefix == "0002" {
        push_flag_if(&mut tokens, "respend", true);
        return Some(ProtocolDissection {
            protocol: Protocol::Git,
            tokens,
            residual_payload: payload.get(4..)?.to_vec(),
            explicit_transport: None,
        });
    }

    if !prefix
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let total = usize::from_str_radix(prefix, 16).ok()?;
    if total < 4 || total > payload.len() {
        return None;
    }
    let body = payload.get(4..total)?;

    if let Some(rest) = body.strip_prefix(b"want ")
        && let Some(line) = rest.strip_suffix(b"\n")
    {
        let text = core::str::from_utf8(line).ok()?;
        let mut parts = text.splitn(2, ' ');
        let oid = parts.next()?;
        let caps = parts.next().unwrap_or("");
        if oid.len() >= 40 && oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            tokens.push_str(" oid \"");
            tokens.push_str(oid);
            tokens.push('"');
            push_str_if(&mut tokens, "caps", caps, "");
            return Some(ProtocolDissection {
                protocol: Protocol::Git,
                tokens,
                residual_payload: payload.get(total..)?.to_vec(),
                explicit_transport: None,
            });
        }
    }

    if (body.starts_with(b"git-upload-pack ")
        || body.starts_with(b"git-receive-pack ")
        || body.starts_with(b"git-upload-archive "))
        && let Some(nul0) = body.iter().position(|&b| b == 0)
    {
        let cmdline = core::str::from_utf8(body.get(..nul0)?).ok()?;
        let (service, repo) = cmdline.split_once(' ')?;
        let mut targethost = "example.com";
        let mut caps = "";
        let mut gitver = 0u8;
        for part in body.get(nul0 + 1..)?.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            let item = core::str::from_utf8(part).ok()?;
            if let Some(h) = item.strip_prefix("host=") {
                targethost = h;
            } else if let Some(c) = item.strip_prefix("caps=") {
                caps = c;
            } else if let Some(v) = item.strip_prefix("version=") {
                gitver = v.parse::<u8>().ok()?;
            }
        }
        push_str_if(&mut tokens, "service", service, "git-upload-pack");
        push_str_if(&mut tokens, "repo", repo, "/repo.git");
        push_str_if(&mut tokens, "targethost", targethost, "example.com");
        push_if(&mut tokens, "gitver", gitver, 2);
        push_str_if(&mut tokens, "caps", caps, "");
    } else {
        let text = core::str::from_utf8(body).ok()?;
        push_str_if(&mut tokens, "pktline", text, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Git,
        tokens,
        residual_payload: payload.get(total..)?.to_vec(),
        explicit_transport: None,
    })
}

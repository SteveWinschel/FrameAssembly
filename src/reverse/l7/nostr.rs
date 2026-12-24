//! Nostr Relay Protocol (NIP-01) (`nostr`) reverse decompiler.
//!
//! Standard: Nostr NIP-01 (<https://github.com/nostr-protocol/nips/blob/master/01.md>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Default NIP-01 `REQ` filter JSON string.
const DEFAULT_FILTER: &str = "{\"kinds\":[1],\"limit\":10}";

/// Finds the byte offset just past the closing `]` of a JSON array starting at index 0.
fn find_json_array_end(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 && b == b']' {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits top-level comma-separated elements of a JSON array interior (without outer `[` `]`).
fn split_top_level(inner: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut start = 0usize;
    for (i, b) in inner.bytes().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.checked_sub(1)?,
            b',' if depth == 0 => {
                out.push(inner.get(start..i)?.trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if in_str || depth != 0 {
        return None;
    }
    out.push(inner.get(start..)?.trim());
    Some(out)
}

/// Decodes a JSON string literal (basic escapes) into an owned `String`.
fn decode_json_str(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// Extracts `id`, `pubkey`, `kind`, and `content` from a JSON event object.
fn parse_event_obj(obj: &str, tokens: &mut String) -> Option<()> {
    let inner = obj.strip_prefix('{')?.strip_suffix('}')?;
    for pair in split_top_level(inner)? {
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        let mut colon = None;
        for (i, b) in pair.bytes().enumerate() {
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.checked_sub(1)?,
                b':' if depth == 0 => {
                    colon = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let c = colon?;
        let key = decode_json_str(pair.get(..c)?.trim())?;
        let val = pair.get(c + 1..)?.trim();
        match key.as_str() {
            "id" => push_str_if(tokens, "eventid", &decode_json_str(val)?, ""),
            "pubkey" => push_str_if(tokens, "pubkey", &decode_json_str(val)?, ""),
            "kind" => push_if(tokens, "kind", val.parse::<u16>().ok()?, 1),
            "content" => push_str_if(tokens, "content", &decode_json_str(val)?, ""),
            _ => {}
        }
    }
    Some(())
}

/// Attempts to dissect a `nostr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nostr(payload: &[u8]) -> Option<ProtocolDissection> {
    let valid_prefix = payload.starts_with(b"[\"EVENT\"")
        || payload.starts_with(b"[\"REQ\"")
        || payload.starts_with(b"[\"CLOSE\"")
        || payload.starts_with(b"[\"OK\"")
        || payload.starts_with(b"[\"EOSE\"")
        || payload.starts_with(b"[\"NOTICE\"");
    if !valid_prefix {
        return None;
    }
    let text = core::str::from_utf8(payload).ok()?;
    let end = find_json_array_end(text)?;
    let arr = text.get(..end)?;
    let elems = split_top_level(arr.get(1..end - 1)?)?;
    let msgtype = decode_json_str(elems.first()?)?;

    let mut tokens = String::from("nostr");
    push_str_if(&mut tokens, "msgtype", &msgtype, "REQ");

    match (msgtype.as_str(), elems.as_slice()) {
        ("REQ", [_, sub_raw, filt]) => {
            push_str_if(&mut tokens, "subid", &decode_json_str(sub_raw)?, "sub1");
            push_str_if(&mut tokens, "filter", filt, DEFAULT_FILTER);
        }
        ("CLOSE" | "EOSE", [_, sub_raw]) => {
            push_str_if(&mut tokens, "subid", &decode_json_str(sub_raw)?, "sub1");
        }
        ("NOTICE", [_, msg_raw]) => {
            push_str_if(&mut tokens, "content", &decode_json_str(msg_raw)?, "");
        }
        ("OK", [_, eid_raw, _accepted, msg_raw]) => {
            push_str_if(&mut tokens, "eventid", &decode_json_str(eid_raw)?, "");
            push_str_if(&mut tokens, "content", &decode_json_str(msg_raw)?, "");
        }
        ("EVENT", [_, ev_obj]) => {
            parse_event_obj(ev_obj, &mut tokens)?;
        }
        ("EVENT", [_, sub_raw, ev_obj]) => {
            push_str_if(&mut tokens, "subid", &decode_json_str(sub_raw)?, "sub1");
            parse_event_obj(ev_obj, &mut tokens)?;
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Nostr,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}

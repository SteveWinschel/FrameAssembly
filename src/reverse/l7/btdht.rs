//! BitTorrent Mainline DHT Protocol (`btdht`) reverse decompiler.
//!
//! Standard: BEP 5 BitTorrent Distributed Hash Table (Kademlia over UDP, bencode).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Parses a bencoded byte string at `off`, returning `(slice, next_off)`.
fn read_bstr(data: &[u8], off: usize) -> Option<(&[u8], usize)> {
    let colon_rel = data.get(off..)?.iter().position(|&b| b == b':')?;
    let len_str = core::str::from_utf8(data.get(off..off + colon_rel)?).ok()?;
    let len = len_str.parse::<usize>().ok()?;
    let start = off.checked_add(colon_rel + 1)?;
    let end = start.checked_add(len)?;
    Some((data.get(start..end)?, end))
}

/// Parses a bencoded integer (`i<val>e`) at `off`, returning `(val, next_off)`.
fn read_bint(data: &[u8], off: usize) -> Option<(i64, usize)> {
    if data.get(off) != Some(&b'i') {
        return None;
    }
    let e_rel = data.get(off + 1..)?.iter().position(|&b| b == b'e')?;
    let s = core::str::from_utf8(data.get(off + 1..off + 1 + e_rel)?).ok()?;
    Some((s.parse::<i64>().ok()?, off + 2 + e_rel))
}

/// Attempts to dissect a `btdht` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_btdht(payload: &[u8]) -> Option<ProtocolDissection> {
    // Strict shared-port guard ahead of btutp on UDP 6881.
    if !payload.starts_with(b"d1:")
        || find_subslice(payload, b"1:t").is_none()
        || find_subslice(payload, b"1:y").is_none()
    {
        return None;
    }
    let mut pos = 1usize;
    let mut msgtype = "";
    let mut query = "";
    let mut txid = "";
    let mut nodeid = "";
    let mut token = "";
    let mut target: &[u8] = &[];
    let mut infohash: &[u8] = &[];
    let mut port: Option<u16> = None;
    let mut impliedport = false;
    let mut errcode: Option<u16> = None;
    let mut errmsg = "";

    while pos < payload.len() && payload[pos] != b'e' {
        let (key, next) = read_bstr(payload, pos)?;
        pos = next;
        match key {
            b"a" | b"r" => {
                if payload.get(pos) != Some(&b'd') {
                    return None;
                }
                pos += 1;
                while pos < payload.len() && payload[pos] != b'e' {
                    let (ak, anext) = read_bstr(payload, pos)?;
                    pos = anext;
                    match ak {
                        b"id" => {
                            let (v, n) = read_bstr(payload, pos)?;
                            nodeid = core::str::from_utf8(v).ok()?;
                            pos = n;
                        }
                        b"token" => {
                            let (v, n) = read_bstr(payload, pos)?;
                            token = core::str::from_utf8(v).ok()?;
                            pos = n;
                        }
                        b"target" => {
                            let (v, n) = read_bstr(payload, pos)?;
                            target = v;
                            pos = n;
                        }
                        b"info_hash" => {
                            let (v, n) = read_bstr(payload, pos)?;
                            infohash = v;
                            pos = n;
                        }
                        b"port" => {
                            let (v, n) = read_bint(payload, pos)?;
                            port = u16::try_from(v).ok();
                            pos = n;
                        }
                        b"implied_port" => {
                            let (v, n) = read_bint(payload, pos)?;
                            impliedport = v != 0;
                            pos = n;
                        }
                        _ => return None,
                    }
                }
                if payload.get(pos) != Some(&b'e') {
                    return None;
                }
                pos += 1;
            }
            b"e" => {
                if payload.get(pos) != Some(&b'l') {
                    return None;
                }
                let (code, p1) = read_bint(payload, pos + 1)?;
                let (msg, p2) = read_bstr(payload, p1)?;
                if payload.get(p2) != Some(&b'e') {
                    return None;
                }
                errcode = u16::try_from(code).ok();
                errmsg = core::str::from_utf8(msg).ok()?;
                pos = p2 + 1;
            }
            b"q" => {
                let (v, n) = read_bstr(payload, pos)?;
                query = core::str::from_utf8(v).ok()?;
                pos = n;
            }
            b"t" => {
                let (v, n) = read_bstr(payload, pos)?;
                txid = core::str::from_utf8(v).ok()?;
                pos = n;
            }
            b"y" => {
                let (v, n) = read_bstr(payload, pos)?;
                msgtype = core::str::from_utf8(v).ok()?;
                pos = n;
            }
            _ => return None,
        }
    }
    if payload.get(pos) != Some(&b'e') || msgtype.is_empty() {
        return None;
    }
    let end = pos + 1;

    let mut t = String::from("btdht");
    push_str_if(&mut t, "msgtype", msgtype, "q");
    if msgtype == "q" {
        push_str_if(&mut t, "query", query, "ping");
    }
    push_str_if(&mut t, "txid", txid, "aa");
    push_str_if(&mut t, "nodeid", nodeid, "abcdefghij0123456789");
    push_bytes_if(&mut t, "target", target, &[]);
    push_bytes_if(&mut t, "infohash", infohash, &[]);
    push_str_if(&mut t, "token", token, "");
    if let Some(p) = port {
        if query == "announce_peer" {
            push_if(&mut t, "port", p, 6881);
        } else {
            push_if(&mut t, "port", p, 0);
        }
    }
    push_bool_if(&mut t, "impliedport", impliedport, false);
    if let Some(ec) = errcode {
        push_if(&mut t, "errcode", ec, 201);
        push_str_if(&mut t, "errmsg", errmsg, "Generic Error");
    }
    Some(sd(
        Protocol::Btdht,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}

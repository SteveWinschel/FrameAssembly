//! Locator/ID Separation Protocol (LISP, RFC 9300 / RFC 9301) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for LISP Data-Plane packets
//! over UDP port `4341` (RFC 9300) and LISP Control-Plane packets over UDP port `4342` (RFC 9301).
//! It validates the 8-byte LISP data header (`flags`, `nonce`, `iid`) and control message headers
//! (`maprequest`, `mapreply`, `mapregister`, `mapnotify`, `ecm`) including LCAF Instance IDs
//! (`0x4003`), `eid` prefixes, `rloc` addresses, `priority`, and `weight`, while eliding default
//! inner payloads cleanly.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u16, be_u32, be_u64, ipv4_at, ipv6_at, push_hex, push_if, sd,
};

/// Appends `eid` and `rloc` modifiers when they differ from default values for `src_ip`.
fn push_lisp_eid_rloc(
    tokens: &mut String,
    eid_ip: IpAddr,
    plen: u8,
    iid: Option<u32>,
    rloc: IpAddr,
    src_ip: Option<IpAddr>,
) {
    if let Some(id) = iid {
        let _ = write!(tokens, " iid {id}");
    }
    let prefer_v6 = src_ip.is_some_and(|ip| ip.is_ipv6());
    let is_def_eid = if prefer_v6 {
        eid_ip == IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)) && plen == 32
    } else {
        eid_ip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)) && plen == 24
    };
    if !is_def_eid {
        let _ = write!(tokens, " eid \"{eid_ip}/{plen}\"");
    }
    if Some(rloc) != src_ip {
        let _ = write!(tokens, " rloc {rloc}");
    }
}

/// Parses an AFI-encoded address (IPv4 `1`, IPv6 `2`, or LCAF Instance ID `16387`) at `offset`.
fn decode_afi_addr(bytes: &[u8], offset: usize) -> Option<(IpAddr, Option<u32>, usize)> {
    if offset + 2 > bytes.len() {
        return None;
    }
    let afi = be_u16(bytes, offset);
    match afi {
        1 if offset + 6 <= bytes.len() => {
            Some((IpAddr::V4(ipv4_at(bytes, offset + 2)), None, offset + 6))
        }
        2 if offset + 18 <= bytes.len() => {
            Some((IpAddr::V6(ipv6_at(bytes, offset + 2)), None, offset + 18))
        }
        16387 if offset + 14 <= bytes.len() => {
            let lcaf_type = bytes[offset + 4];
            let lcaf_len = be_u16(bytes, offset + 6) as usize;
            let end = offset.checked_add(8)?.checked_add(lcaf_len)?;
            if lcaf_type != 2 || end > bytes.len() || lcaf_len < 6 {
                return None;
            }
            let iid = be_u32(bytes, offset + 8) & 0x00FF_FFFF;
            let (inner_ip, _, next) = decode_afi_addr(bytes, offset + 12)?;
            Some((inner_ip, Some(iid), next.max(end)))
        }
        _ => None,
    }
}

/// Decompiles an RFC 9301 LISP Control-Plane message over UDP port `4342`.
fn dissect_lisp_control(bytes: &[u8], src_ip: Option<IpAddr>) -> Option<ProtocolDissection> {
    if bytes.len() < 4 {
        return None;
    }
    let mtype = bytes[0] >> 4;
    let flags_lo = bytes[0] & 0x0F;
    let mut tokens = String::from("lisp");

    match mtype {
        1 if bytes.len() >= 12 => {
            tokens.push_str(" maprequest");
            push_hex(&mut tokens, "flags", u64::from(flags_lo), 0, 2);
            let nonce = be_u64(bytes, 4);
            push_hex(&mut tokens, "nonce", nonce, 0x1122_3344_5566_7788, 16);
            let (_, _, rloc_off) = decode_afi_addr(bytes, 12)?;
            let (rloc, _, prefix_off) = decode_afi_addr(bytes, rloc_off)?;
            if prefix_off + 2 > bytes.len() {
                return None;
            }
            let plen = bytes[prefix_off + 1];
            let (eid_ip, iid, end_off) = decode_afi_addr(bytes, prefix_off + 2)?;
            push_lisp_eid_rloc(&mut tokens, eid_ip, plen, iid, rloc, src_ip);
            Some(sd(Protocol::Lisp, tokens, bytes[end_off..].to_vec()))
        }
        2 if bytes.len() >= 24 => {
            tokens.push_str(" mapreply");
            push_hex(&mut tokens, "flags", u64::from(flags_lo), 0, 2);
            let nonce = be_u64(bytes, 4);
            push_hex(&mut tokens, "nonce", nonce, 0x1122_3344_5566_7788, 16);
            let plen = bytes[17];
            let (eid_ip, iid, loc_off) = decode_afi_addr(bytes, 22)?;
            if loc_off + 6 > bytes.len() {
                if let Some(id) = iid {
                    let _ = write!(tokens, " iid {id}");
                }
                let _ = write!(tokens, " eid \"{eid_ip}/{plen}\"");
                return Some(sd(Protocol::Lisp, tokens, bytes[loc_off..].to_vec()));
            }
            let prio = bytes[loc_off];
            let weight = bytes[loc_off + 1];
            let (rloc, _, end_off) = decode_afi_addr(bytes, loc_off + 6)?;
            push_lisp_eid_rloc(&mut tokens, eid_ip, plen, iid, rloc, src_ip);
            push_if(&mut tokens, "priority", prio, 1);
            push_if(&mut tokens, "weight", weight, 100);
            Some(sd(Protocol::Lisp, tokens, bytes[end_off..].to_vec()))
        }
        3 | 4 if bytes.len() >= 28 => {
            tokens.push_str(if mtype == 3 {
                " mapregister"
            } else {
                " mapnotify"
            });
            push_hex(&mut tokens, "flags", u64::from(flags_lo), 0, 2);
            let nonce = be_u64(bytes, 4);
            push_hex(&mut tokens, "nonce", nonce, 0x1122_3344_5566_7788, 16);
            let auth_len = be_u16(bytes, 14) as usize;
            let rec_off = 16usize.checked_add(auth_len)?;
            if rec_off + 10 > bytes.len() {
                return None;
            }
            let plen = bytes[rec_off + 5];
            let (eid_ip, iid, loc_off) = decode_afi_addr(bytes, rec_off + 10)?;
            if loc_off + 6 > bytes.len() {
                if let Some(id) = iid {
                    let _ = write!(tokens, " iid {id}");
                }
                let _ = write!(tokens, " eid \"{eid_ip}/{plen}\"");
                return Some(sd(Protocol::Lisp, tokens, bytes[loc_off..].to_vec()));
            }
            let prio = bytes[loc_off];
            let weight = bytes[loc_off + 1];
            let (rloc, _, end_off) = decode_afi_addr(bytes, loc_off + 6)?;
            push_lisp_eid_rloc(&mut tokens, eid_ip, plen, iid, rloc, src_ip);
            push_if(&mut tokens, "priority", prio, 1);
            push_if(&mut tokens, "weight", weight, 100);
            Some(sd(Protocol::Lisp, tokens, bytes[end_off..].to_vec()))
        }
        8 => {
            tokens.push_str(" ecm");
            push_hex(&mut tokens, "flags", u64::from(flags_lo), 0, 2);
            let inner = &bytes[4..];
            let is_default_ecm = inner.len() >= 28
                && inner[0] == 0x45
                && inner[9] == 17
                && inner[12..20] == [198, 51, 100, 1, 198, 51, 100, 2]
                && inner.get(20..24) == Some(&[0x10, 0xf6, 0x10, 0xf6][..]);
            let mut residual = Vec::new();
            if is_default_ecm {
                if let Some(sub) = inner.get(28..)
                    && sub.len() >= 12
                    && (sub[0] >> 4) == 1
                {
                    let nonce = be_u64(sub, 4);
                    push_hex(&mut tokens, "nonce", nonce, 0x1122_3344_5566_7788, 16);
                    if let Some((_, _, rloc_off)) = decode_afi_addr(sub, 12)
                        && let Some((rloc, _, prefix_off)) = decode_afi_addr(sub, rloc_off)
                        && prefix_off + 2 <= sub.len()
                    {
                        let plen = sub[prefix_off + 1];
                        if let Some((eid_ip, iid, end_off)) = decode_afi_addr(sub, prefix_off + 2)
                            && end_off == sub.len()
                        {
                            push_lisp_eid_rloc(&mut tokens, eid_ip, plen, iid, rloc, src_ip);
                        } else {
                            residual.extend_from_slice(inner);
                        }
                    } else {
                        residual.extend_from_slice(inner);
                    }
                } else {
                    residual.extend_from_slice(inner);
                }
            } else {
                residual.extend_from_slice(inner);
            }
            Some(sd(Protocol::Lisp, tokens, residual))
        }
        _ => None,
    }
}

/// Decompiles an RFC 9300 LISP Data (`4341`) or RFC 9301 LISP Control (`4342`) UDP payload.
pub(crate) fn dissect_lisp(
    bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    if src_port == 4342 || dst_port == 4342 {
        return dissect_lisp_control(bytes, src_ip);
    }
    if bytes.len() < 8 {
        return None;
    }
    let flags = bytes[0];
    let nonce24 = (u64::from(bytes[1]) << 16) | (u64::from(bytes[2]) << 8) | u64::from(bytes[3]);
    let iid24 = (u32::from(bytes[4]) << 16) | (u32::from(bytes[5]) << 8) | u32::from(bytes[6]);
    let def_flags = if nonce24 != 0 { 0x88 } else { 0x08 };

    let mut tokens = String::from("lisp");
    push_hex(&mut tokens, "flags", u64::from(flags), def_flags, 2);
    push_hex(&mut tokens, "nonce", nonce24, 0, 1);
    push_if(&mut tokens, "iid", iid24, 0);

    let inner = &bytes[8..];
    let def_v4 = crate::builders::l3::gre::default_gre_inner_packet(0x0800);
    let def_v6 = crate::builders::l3::gre::default_gre_inner_packet(0x86DD);
    let residual = if inner == def_v4.as_slice() || inner == def_v6.as_slice() {
        &[][..]
    } else {
        inner
    };
    Some(sd(Protocol::Lisp, tokens, residual.to_vec()))
}

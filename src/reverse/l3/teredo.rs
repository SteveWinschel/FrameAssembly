//! Teredo IPv6-over-UDP Tunneling (`teredo`, RFC 4380) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 4380 Teredo
//! IPv6-over-UDP (`teredo`) packets carried over UDP port `3544`. Validates optional
//! Authentication (`0x0001`) and Origin Indication (`0x0000`) headers ahead of a Version `6`
//! IPv6 header, unmasks obfuscated client port and IPv4 address values, checks `inneripv6`
//! against default `2001:db8::1`, and preserves encapsulated bytes cleanly in `residual_payload`.

use alloc::string::String;
use core::fmt::Write as _;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, ipv6_at, push_if, sd};

/// Decompiles an RFC 4380 `teredo` UDP payload (`port == 3544`) into [`ProtocolDissection`].
pub(crate) fn dissect_teredo(b: &[u8]) -> Option<ProtocolDissection> {
    let mut off = 0usize;
    let mut has_auth = false;
    let mut origin: Option<(u16, Ipv4Addr)> = None;

    if b.get(off..off + 2) == Some(&[0x00, 0x01]) {
        let id_len = usize::from(*b.get(off + 2)?);
        let au_len = usize::from(*b.get(off + 3)?);
        let auth_len = 13usize.checked_add(id_len)?.checked_add(au_len)?;
        off = off.checked_add(auth_len)?;
        has_auth = true;
    }

    if b.get(off..off + 2) == Some(&[0x00, 0x00]) {
        if off + 8 > b.len() {
            return None;
        }
        let port = be_u16(b, off + 2) ^ 0xFFFF;
        let ip = Ipv4Addr::new(
            b[off + 4] ^ 0xFF,
            b[off + 5] ^ 0xFF,
            b[off + 6] ^ 0xFF,
            b[off + 7] ^ 0xFF,
        );
        origin = Some((port, ip));
        off += 8;
    }

    let ipv6 = b.get(off..)?;
    if ipv6.len() < 40 || (ipv6[0] >> 4) != 6 {
        return None;
    }
    let plen = usize::from(be_u16(ipv6, 4));
    let dst_v6 = ipv6_at(ipv6, 24);
    let data_end = 40usize.saturating_add(plen).min(ipv6.len());
    let residual = ipv6.get(40..data_end)?.to_vec();

    let mut tokens = String::from("teredo");
    if has_auth {
        tokens.push_str(" auth");
    }
    if let Some((cport, cip)) = origin {
        tokens.push_str(" origin");
        push_if(&mut tokens, "clientport", cport, 12345);
        if cip != Ipv4Addr::new(192, 0, 2, 1) {
            let _ = write!(tokens, " clientip {cip}");
        }
    }
    if dst_v6 != Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1) {
        let _ = write!(tokens, " inneripv6 {dst_v6}");
    }

    Some(sd(Protocol::Teredo, tokens, residual))
}

//! Transmission Control Protocol (TCP, RFC 9293 / RFC 7323) Layer 4 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 9293 Transmission
//! Control Protocol (`tcp`, IP protocol `6`) headers and RFC 7323 TCP header options in
//! FrameAssembly. It extracts source and destination ports (`srcport`, `dstport`), 32-bit sequence
//! and acknowledgment numbers (`seq`, `acknum`), control flags (`syn`, `ack`, `fin`, `rst`, `psh`,
//! `urg`, `ece`, `cwr`), receive window (`win`), urgent pointer (`urgent`), and TCP options (`mss`,
//! `wscale`, `sackperm`, `tsval`, `tsecr`).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::{L4Modifiers, Protocol, TcpFlag, TcpOptions};
use crate::reverse::{ProtocolDissection, be_u16, be_u32, sd};

/// Slices a 20+ byte TCP header from `ip_body`, populating `l4`, `seq`, `ack_num`, `win`, and
/// `l4_payload`, and returning `Some((src_port, dst_port, is_tx_offload))` when at least 20 bytes are present.
#[allow(
    clippy::too_many_arguments,
    reason = "populates dissected TCP header fields in place without intermediate wrapper allocation"
)]
pub(crate) fn dissect_tcp_header(
    ip_body: &[u8],
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    is_truncated: bool,
    l4: &mut L4Modifiers,
    seq: &mut Option<u32>,
    ack_num: &mut Option<u32>,
    win: &mut Option<u16>,
    l4_payload: &mut Vec<u8>,
) -> Option<(u16, u16, bool)> {
    if ip_body.len() < 20 {
        return None;
    }
    let (sp, dp) = (be_u16(ip_body, 0), be_u16(ip_body, 2));
    let doff = (((ip_body[12] >> 4) as usize) * 4).clamp(20, ip_body.len());
    let (fb, urg) = (ip_body[13], be_u16(ip_body, 18));
    let flags = [
        (0x02, TcpFlag::Syn),
        (0x01, TcpFlag::Fin),
        (0x04, TcpFlag::Rst),
        (0x08, TcpFlag::Psh),
        (0x10, TcpFlag::Ack),
        (0x20, TcpFlag::Urg),
        (0x40, TcpFlag::Ece),
        (0x80, TcpFlag::Cwr),
    ];
    l4.tcp_flags = flags
        .into_iter()
        .filter_map(|(m, f)| ((fb & m) != 0).then_some(f))
        .collect();

    let mut is_tx_offload = false;
    let wire_csum = be_u16(ip_body, 16);
    if !is_truncated
        && let (Some(sip), Some(dip)) = (src_ip, dst_ip)
        && sip.is_ipv4() == dip.is_ipv4()
    {
        let partial_seed = !crate::packet::l4_pseudo_checksum(sip, dip, 6, ip_body.len(), &[]);
        if wire_csum == 0 || wire_csum == partial_seed {
            is_tx_offload = true;
        } else {
            let expected = crate::packet::l4_pseudo_checksum(
                sip,
                dip,
                6,
                ip_body.len(),
                &[&ip_body[..16], &[0, 0], &ip_body[18..]],
            );
            if wire_csum != expected {
                l4.bad_checksum = true;
            }
        }
    }

    let ap = &ip_body[doff..];
    *l4_payload = ap.to_vec();
    *seq = Some(be_u32(ip_body, 4));
    *ack_num = Some(be_u32(ip_body, 8));
    *win = Some(be_u16(ip_body, 14));
    l4.src_port = Some(sp);
    l4.dst_port = Some(dp);
    l4.urgent = (urg != 0).then_some(urg);
    l4.tcp_options = parse_tcp_options(&ip_body[20..doff]);
    Some((sp, dp, is_tx_offload))
}

/// Parses RFC 793 / RFC 2018 / RFC 2385 / RFC 7323 / RFC 7413 TCP header options.
pub(crate) fn parse_tcp_options(opts: &[u8]) -> Option<TcpOptions> {
    let (mut p, mut any, mut i) = (TcpOptions::default(), false, 0usize);
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            2 if i + 4 <= opts.len() && opts[i + 1] == 4 => {
                (p.mss, any, i) = (Some(be_u16(opts, i + 2)), true, i + 4);
            }
            3 if i + 3 <= opts.len() && opts[i + 1] == 3 => {
                (p.wscale, any, i) = (Some(opts[i + 2]), true, i + 3);
            }
            4 if i + 2 <= opts.len() && opts[i + 1] == 2 => {
                (p.sack_perm, any, i) = (true, true, i + 2);
            }
            5 if i + 2 <= opts.len()
                && opts[i + 1] >= 10
                && (usize::from(opts[i + 1]) - 2).is_multiple_of(8)
                && i + usize::from(opts[i + 1]) <= opts.len() =>
            {
                let len = usize::from(opts[i + 1]);
                let mut off = i + 2;
                while off + 8 <= i + len {
                    p.sack_blocks
                        .push((be_u32(opts, off), be_u32(opts, off + 4)));
                    off += 8;
                }
                any = true;
                i += len;
            }
            8 if i + 10 <= opts.len() && opts[i + 1] == 10 => {
                (p.tsval, p.tsecr, any, i) = (
                    Some(be_u32(opts, i + 2)),
                    Some(be_u32(opts, i + 6)),
                    true,
                    i + 10,
                );
            }
            19 if i + 2 <= opts.len()
                && opts[i + 1] >= 2
                && i + usize::from(opts[i + 1]) <= opts.len() =>
            {
                let len = usize::from(opts[i + 1]);
                p.tcp_md5 = Some(opts[i + 2..i + len].to_vec());
                any = true;
                i += len;
            }
            29 if i + 2 <= opts.len()
                && opts[i + 1] >= 2
                && i + usize::from(opts[i + 1]) <= opts.len() =>
            {
                let len = usize::from(opts[i + 1]);
                p.tcp_ao = Some(opts[i + 2..i + len].to_vec());
                any = true;
                i += len;
            }
            30 if i + 2 <= opts.len()
                && opts[i + 1] >= 2
                && i + usize::from(opts[i + 1]) <= opts.len() =>
            {
                let len = usize::from(opts[i + 1]);
                p.mptcp = Some(opts[i + 2..i + len].to_vec());
                any = true;
                i += len;
            }
            34 if i + 2 <= opts.len()
                && opts[i + 1] >= 2
                && i + usize::from(opts[i + 1]) <= opts.len() =>
            {
                let len = usize::from(opts[i + 1]);
                p.tfo = Some(opts[i + 2..i + len].to_vec());
                any = true;
                i += len;
            }
            254 if i + 4 <= opts.len()
                && opts[i + 1] >= 4
                && i + usize::from(opts[i + 1]) <= opts.len()
                && opts[i + 2..i + 4] == [0xF9, 0x89] =>
            {
                let len = usize::from(opts[i + 1]);
                p.tfo = Some(opts[i + 4..i + len].to_vec());
                any = true;
                i += len;
            }
            _ if i + 2 <= opts.len() => i = i.saturating_add((opts[i + 1] as usize).max(2)),
            _ => break,
        }
    }
    any.then_some(p)
}

/// Appends `sackblock`, `tcpmd5`, and `tfo` modifiers from parsed [`TcpOptions`].
pub(crate) fn append_sack_md5_tfo_tokens(
    parts: &mut Vec<String>,
    opts: &TcpOptions,
    skip_sack: bool,
    skip_md5: bool,
    skip_tfo: bool,
) {
    use core::fmt::Write as _;
    if !skip_sack {
        for &(left, right) in &opts.sack_blocks {
            parts.push(alloc::format!("sackblock {left} {right}"));
        }
    }
    if !skip_md5 && let Some(md5) = &opts.tcp_md5 {
        let mut hex = String::with_capacity(md5.len() * 2);
        for b in md5 {
            let _ = write!(hex, "{b:02x}");
        }
        parts.push(alloc::format!("tcpmd5 \"{hex}\""));
    }
    if !skip_tfo && let Some(tfo) = &opts.tfo {
        let mut hex = String::with_capacity(tfo.len() * 2);
        for b in tfo {
            let _ = write!(hex, "{b:02x}");
        }
        parts.push(alloc::format!("tfo \"{hex}\""));
    }
}

/// Appends `tcpao` and `mptcp` keyword modifiers from parsed [`TcpOptions`], compacting canonical defaults to `""`.
pub(crate) fn append_tcp_ao_mptcp_tokens(
    parts: &mut Vec<String>,
    opts: &TcpOptions,
    skip_tcp_ao: bool,
    skip_mptcp: bool,
) {
    use core::fmt::Write as _;
    const DEFAULT_TCP_AO: [u8; 14] = [
        1, 1, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    ];
    const DEFAULT_MPTCP: [u8; 10] = [0x10, 0x81, 0, 0, 0, 0, 0, 0, 0, 1];
    if !skip_tcp_ao && let Some(ao) = &opts.tcp_ao {
        if ao.as_slice() == DEFAULT_TCP_AO {
            parts.push(String::from("tcpao \"\""));
        } else {
            let mut hex = String::with_capacity(ao.len() * 2);
            for b in ao {
                let _ = write!(hex, "{b:02x}");
            }
            parts.push(format!("tcpao \"{hex}\""));
        }
    }
    if !skip_mptcp && let Some(mp) = &opts.mptcp {
        if mp.as_slice() == DEFAULT_MPTCP {
            parts.push(String::from("mptcp \"\""));
        } else {
            let mut hex = String::with_capacity(mp.len() * 2);
            for b in mp {
                let _ = write!(hex, "{b:02x}");
            }
            parts.push(format!("mptcp \"{hex}\""));
        }
    }
}

/// Constructs a raw `tcp` [`ProtocolDissection`] preserving `payload` as residual payload bytes.
pub(crate) fn dissect_tcp(payload: &[u8]) -> ProtocolDissection {
    sd(Protocol::Tcp, String::from("tcp"), payload.to_vec())
}

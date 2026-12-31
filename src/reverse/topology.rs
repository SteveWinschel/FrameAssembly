//! Deterministic host topology discovery and directional endpoint resolution for `frameassembly reverse`.
//!
//! This module implements Stage 3 of the FrameAssembly reverse decompiler pipeline. Given a slice
//! of [`DissectedPacket`] frames, [`build_topology`] discovers all unique network endpoints in
//! deterministic order of first appearance, assigns sequential `host1`, `host2`, ... identifiers,
//! tracks dominant unicast MAC addresses per IP endpoint, pairs broadcast/multicast/unspecified
//! frames with same-family peer hosts without polluting the `host` table with multicast/broadcast
//! addresses, locks directional arrows (`->` vs `<-`) per unordered host pair, and computes
//! minimal `srcmac`/`dstmac` statement overrides where wire MACs diverge from FrameAssembly's
//! [`derive_host_mac`] and protocol builders.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::HashMap;

use crate::ast::{Direction, Protocol};

use super::DissectedPacket;
use super::container::NormalizedFrame;

/// Lightweight L2/L3-only endpoint metadata extracted in `O(1)` without L7 dissection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct L2L3EndpointInfo {
    /// Whether the frame participates in IP-based host topology (`IPv4`/`IPv6`/`ARP`/`VTP` with IP).
    pub is_ip_domain: bool,
    /// Whether the frame is an IPv6 packet (when `is_ip_domain` is `true`).
    pub is_ipv6: bool,
    /// Whether the frame is an IPv6 NDP message (`ICMPv6` `133..=137`).
    pub is_ndp: bool,
    /// Whether the capture linktype was L3-only (`RAW`/`IPV4`/`IPV6`/`NULL`/`LOOP`).
    pub is_l3_only: bool,
    /// Whether the capture linktype carried a real destination MAC (`true` only on `ETHERNET`).
    pub has_dst_mac: bool,
    /// Source MAC address.
    pub src_mac: [u8; 6],
    /// Destination MAC address.
    pub dst_mac: [u8; 6],
    /// Source IP address if present (IPv4/IPv6 header, ARP SPA, or VTP updater IP).
    pub src_ip: Option<IpAddr>,
    /// Destination IP address if present (IPv4/IPv6 header or ARP TPA).
    pub dst_ip: Option<IpAddr>,
}

/// Extracts L2/L3 host-discovery metadata directly from a [`NormalizedFrame`] in `O(1)` time
/// without allocating payloads or running L7 protocol dissectors.
pub(crate) fn inspect_l2_l3_endpoints(frame: &NormalizedFrame) -> L2L3EndpointInfo {
    let bytes = frame.eth_bytes.as_slice();
    if frame.linktype == crate::pcap::LINKTYPE_LINUX_SLL2
        && bytes.len() >= 25
        && super::be_u16(bytes, 0) == 0x00FA
        && super::be_u16(bytes, 8) == 290
    {
        return L2L3EndpointInfo {
            is_ip_domain: false,
            is_ipv6: false,
            is_ndp: false,
            is_l3_only: false,
            has_dst_mac: false,
            src_mac: [0, 0, 0, 0, 0, 1],
            dst_mac: [0, 0, 0, 0, 0, 2],
            src_ip: None,
            dst_ip: None,
        };
    }

    let dst_mac = if bytes.len() >= 6 {
        super::mac_at(bytes, 0)
    } else {
        [0; 6]
    };
    let src_mac = if bytes.len() >= 12 {
        super::mac_at(bytes, 6)
    } else {
        [0; 6]
    };
    let mut ethertype = if bytes.len() >= 14 {
        super::be_u16(bytes, 12)
    } else {
        0x88B5
    };
    let mut offset = 14usize.min(bytes.len());

    // Peel up to 16 stacked IEEE 802.1Q / 802.1ad VLAN tags.
    let mut vlan_tags = 0usize;
    while matches!(ethertype, 0x8100 | 0x88A8 | 0x9100)
        && vlan_tags < 16
        && offset + 4 <= bytes.len()
    {
        ethertype = super::be_u16(bytes, offset + 2);
        offset += 4;
        vlan_tags += 1;
    }

    // Peel MPLS shim stack (0x8847/0x8848) and optional EoMPLS 4B control word.
    if matches!(ethertype, 0x8847 | 0x8848) {
        while offset + 4 <= bytes.len() {
            let bos = (bytes[offset + 2] & 0x01) != 0;
            offset += 4;
            if bos {
                break;
            }
        }
        if let Some(&first_byte) = bytes.get(offset) {
            match first_byte >> 4 {
                4 => ethertype = 0x0800,
                6 => ethertype = 0x86DD,
                _ => {
                    if let Some(cw_end) = offset.checked_add(18)
                        && cw_end <= bytes.len()
                        && bytes[offset..offset + 4] == [0, 0, 0, 0]
                    {
                        let inner_et = super::be_u16(bytes, offset + 16);
                        if matches!(
                            inner_et,
                            0x0800 | 0x86DD | 0x0806 | 0x888E | 0x88CC | 0x8809 | 1..=1500
                        ) {
                            ethertype = inner_et;
                            offset = cw_end;
                        }
                    }
                }
            }
        }
    }

    let mut l2_end = bytes.len();
    let mut cisco_pid = None;
    if ethertype <= 1500 {
        l2_end = offset
            .saturating_add(usize::from(ethertype))
            .min(bytes.len());
        if l2_end >= offset + 8
            && bytes.get(offset..offset + 6) == Some(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C])
        {
            cisco_pid = Some(super::be_u16(bytes, offset + 6));
            offset += 8;
        } else if l2_end >= offset + 8
            && bytes.get(offset..offset + 6) == Some(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00])
        {
            ethertype = super::be_u16(bytes, offset + 6);
            offset += 8;
        }
    }

    let slice = bytes.get(offset.min(l2_end)..l2_end).unwrap_or(&[]);
    if ethertype == 0x0800 && slice.len() >= 20 && (slice[0] >> 4) == 4 {
        return L2L3EndpointInfo {
            is_ip_domain: true,
            is_ipv6: false,
            is_ndp: false,
            is_l3_only: frame.is_l3_only,
            has_dst_mac: frame.has_dst_mac,
            src_mac,
            dst_mac,
            src_ip: Some(IpAddr::V4(super::ipv4_at(slice, 12))),
            dst_ip: Some(IpAddr::V4(super::ipv4_at(slice, 16))),
        };
    }
    if ethertype == 0x86DD && slice.len() >= 40 && (slice[0] >> 4) == 6 {
        let mut next_hdr = slice[6];
        let mut pos = 40usize;
        for _ in 0..8 {
            if matches!(next_hdr, 0 | 43 | 60) && pos + 2 <= slice.len() {
                if next_hdr == 43 && slice.get(pos + 2) == Some(&4) {
                    break;
                }
                let ext_len = (usize::from(slice[pos + 1]) + 1) * 8;
                if pos + ext_len > slice.len() {
                    break;
                }
                next_hdr = slice[pos];
                pos += ext_len;
            } else if next_hdr == 44 && pos + 8 <= slice.len() {
                next_hdr = slice[pos];
                pos += 8;
            } else {
                break;
            }
        }
        let is_ndp = next_hdr == 58
            && slice
                .get(pos)
                .is_some_and(|&icmp_type| (133..=137).contains(&icmp_type));
        return L2L3EndpointInfo {
            is_ip_domain: true,
            is_ipv6: true,
            is_ndp,
            is_l3_only: frame.is_l3_only,
            has_dst_mac: frame.has_dst_mac,
            src_mac,
            dst_mac,
            src_ip: Some(IpAddr::V6(super::ipv6_at(slice, 8))),
            dst_ip: Some(IpAddr::V6(super::ipv6_at(slice, 24))),
        };
    }
    if ethertype == 0x0806 && slice.len() >= 28 {
        return L2L3EndpointInfo {
            is_ip_domain: true,
            is_ipv6: false,
            is_ndp: false,
            is_l3_only: frame.is_l3_only,
            has_dst_mac: frame.has_dst_mac,
            src_mac,
            dst_mac,
            src_ip: Some(IpAddr::V4(super::ipv4_at(slice, 14))),
            dst_ip: Some(IpAddr::V4(super::ipv4_at(slice, 24))),
        };
    }
    if cisco_pid == Some(0x2003) && slice.len() >= 72 && slice[1] == 0x01 {
        let ip_slice = &slice[40..44];
        if ip_slice != [10, 0, 0, 1] {
            let v4 = Ipv4Addr::new(ip_slice[0], ip_slice[1], ip_slice[2], ip_slice[3]);
            if !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast() {
                return L2L3EndpointInfo {
                    is_ip_domain: true,
                    is_ipv6: false,
                    is_ndp: false,
                    is_l3_only: frame.is_l3_only,
                    has_dst_mac: frame.has_dst_mac,
                    src_mac,
                    dst_mac,
                    src_ip: Some(IpAddr::V4(v4)),
                    dst_ip: None,
                };
            }
        }
    }

    L2L3EndpointInfo {
        is_ip_domain: false,
        is_ipv6: false,
        is_ndp: false,
        is_l3_only: frame.is_l3_only,
        has_dst_mac: frame.has_dst_mac,
        src_mac,
        dst_mac,
        src_ip: None,
        dst_ip: None,
    }
}

/// Incremental 2-pass topology builder for unlimited streaming `reverse` and `reverse -c`.
///
/// Pass 1 calls [`Self::observe_info`] followed by
/// [`Self::finalize_pass1`] to finalize all `host1..hostN` declarations (including broadcast/multicast
/// fallback peers) without storing a per-packet endpoint array. Pass 2 calls
/// [`Self::resolve_packet`] to compute directional arrows and MAC overrides on the fly.
#[derive(Debug, Default)]
pub(crate) struct StreamingTopology {
    /// Ordered discovered `host1..hostN` definitions.
    pub hosts: Vec<DiscoveredHost>,
    /// Index table keyed by `(ip, unicast_mac)`.
    ip_mac_to_host: HashMap<(IpAddr, [u8; 6]), usize>,
    /// Primary host index per IP address.
    ip_primary_host: HashMap<IpAddr, usize>,
    /// Index table keyed by pure-L2 unicast MAC.
    mac_to_l2_host: HashMap<[u8; 6], usize>,
    /// Locked `(caller_idx, callee_idx)` initiator orientation per unordered host pair.
    pair_initiators: HashMap<(usize, usize), (usize, usize)>,
    /// Observed fallback peer hints for IPv4 broadcast/multicast/unspecified frames.
    v4_fallback_mac: Option<[u8; 6]>,
    /// Whether an IPv4 frame lacked both unicast endpoints.
    v4_saw_neither: bool,
    /// Observed second-side MAC hint when an IPv4 frame lacked both unicast endpoints.
    v4_second_mac: Option<[u8; 6]>,
    /// Whether an IPv4 frame lacked one unicast endpoint.
    v4_saw_one_missing: bool,
    /// Observed fallback peer hints for IPv6 frames.
    v6_fallback_mac: Option<[u8; 6]>,
    /// Whether an IPv6 frame lacked both unicast endpoints.
    v6_saw_neither: bool,
    /// Whether an IPv6 frame lacked one unicast endpoint.
    v6_saw_one_missing: bool,
    /// Whether an IPv6/IPv4 frame saw an L3-only linktype during fallback synthesis.
    v4_fallback_l3_only: bool,
    /// Whether an IPv6 frame saw an L3-only linktype during fallback synthesis.
    v6_fallback_l3_only: bool,
    /// Whether a pure-L2 frame lacked both unicast MAC endpoints.
    l2_saw_neither: bool,
    /// Whether a pure-L2 frame lacked one unicast MAC endpoint.
    l2_saw_one_missing: bool,
}

impl StreamingTopology {
    /// Creates an empty streaming topology tracker.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Observes one frame's L2/L3 endpoint metadata during Pass 1.
    pub(crate) fn observe_info(&mut self, info: &L2L3EndpointInfo) {
        if info.is_ip_domain {
            let src_unicast = info.src_ip.filter(|&ip| is_unicast_ip(ip));
            let dst_unicast = info.dst_ip.filter(|&ip| is_unicast_ip(ip));
            if let Some(src_ip) = src_unicast {
                register_ip_host(
                    &mut self.hosts,
                    &mut self.ip_mac_to_host,
                    &mut self.ip_primary_host,
                    src_ip,
                    info.src_mac,
                    info.is_l3_only,
                );
            }
            if let Some(dst_ip) = dst_unicast {
                let effective_dst_mac =
                    if !info.has_dst_mac || (info.is_ndp && info.dst_mac == [0, 0, 0, 0, 0, 2]) {
                        [0; 6]
                    } else {
                        info.dst_mac
                    };
                register_ip_host(
                    &mut self.hosts,
                    &mut self.ip_mac_to_host,
                    &mut self.ip_primary_host,
                    dst_ip,
                    effective_dst_mac,
                    info.is_l3_only,
                );
            }
            match (src_unicast, dst_unicast) {
                (Some(_), Some(_)) => {}
                (Some(_), None) => {
                    if info.is_ipv6 {
                        self.v6_saw_one_missing = true;
                        self.v6_fallback_l3_only |= info.is_l3_only;
                        if is_unicast_mac(info.dst_mac) && self.v6_fallback_mac.is_none() {
                            self.v6_fallback_mac = Some(info.dst_mac);
                        }
                    } else {
                        self.v4_saw_one_missing = true;
                        self.v4_fallback_l3_only |= info.is_l3_only;
                        if is_unicast_mac(info.dst_mac) && self.v4_fallback_mac.is_none() {
                            self.v4_fallback_mac = Some(info.dst_mac);
                        }
                    }
                }
                (None, Some(_)) => {
                    if info.is_ipv6 {
                        self.v6_saw_one_missing = true;
                        self.v6_fallback_l3_only |= info.is_l3_only;
                        if is_unicast_mac(info.src_mac) && self.v6_fallback_mac.is_none() {
                            self.v6_fallback_mac = Some(info.src_mac);
                        }
                    } else {
                        self.v4_saw_one_missing = true;
                        self.v4_fallback_l3_only |= info.is_l3_only;
                        if is_unicast_mac(info.src_mac) && self.v4_fallback_mac.is_none() {
                            self.v4_fallback_mac = Some(info.src_mac);
                        }
                    }
                }
                (None, None) => {
                    if info.is_ipv6 {
                        self.v6_saw_neither = true;
                        self.v6_fallback_l3_only |= info.is_l3_only;
                        if is_unicast_mac(info.src_mac) && self.v6_fallback_mac.is_none() {
                            self.v6_fallback_mac = Some(info.src_mac);
                        }
                    } else {
                        self.v4_saw_neither = true;
                        self.v4_fallback_l3_only |= info.is_l3_only;
                        if is_unicast_mac(info.src_mac) && self.v4_fallback_mac.is_none() {
                            self.v4_fallback_mac = Some(info.src_mac);
                        }
                        if is_unicast_mac(info.dst_mac) && self.v4_second_mac.is_none() {
                            self.v4_second_mac = Some(info.dst_mac);
                        }
                    }
                }
            }
        } else {
            let src_ok = is_unicast_mac(info.src_mac);
            let dst_ok = info.has_dst_mac && is_unicast_mac(info.dst_mac);
            if src_ok {
                self.mac_to_l2_host.entry(info.src_mac).or_insert_with(|| {
                    let new_idx = self.hosts.len();
                    self.hosts.push(DiscoveredHost {
                        name: format!("host{}", new_idx + 1),
                        ip: None,
                        mac: Some(info.src_mac),
                    });
                    new_idx
                });
            }
            if dst_ok {
                self.mac_to_l2_host.entry(info.dst_mac).or_insert_with(|| {
                    let new_idx = self.hosts.len();
                    self.hosts.push(DiscoveredHost {
                        name: format!("host{}", new_idx + 1),
                        ip: None,
                        mac: Some(info.dst_mac),
                    });
                    new_idx
                });
            }
            match (src_ok, dst_ok) {
                (true, true) => {}
                (true, false) | (false, true) => self.l2_saw_one_missing = true,
                (false, false) => self.l2_saw_neither = true,
            }
        }
    }

    /// Synthesizes deterministic fallback peer hosts at the end of Pass 1 so `self.hosts`
    /// is complete before Pass 2 writes the first `host` block.
    pub(crate) fn finalize_pass1(&mut self) {
        let v4_count = self
            .hosts
            .iter()
            .filter(|h| matches!(h.ip, Some(IpAddr::V4(_))))
            .count();
        if self.v4_saw_neither && v4_count == 0 {
            let first = find_or_create_ip_peer(
                &mut self.hosts,
                &mut self.ip_primary_host,
                None,
                false,
                self.v4_fallback_mac.unwrap_or([0; 6]),
                self.v4_fallback_l3_only,
            );
            let _ = find_or_create_ip_peer(
                &mut self.hosts,
                &mut self.ip_primary_host,
                Some(first),
                false,
                self.v4_second_mac.unwrap_or([0; 6]),
                self.v4_fallback_l3_only,
            );
        } else if (self.v4_saw_one_missing || self.v4_saw_neither) && v4_count < 2 {
            let exclude = (v4_count == 1)
                .then(|| {
                    self.hosts
                        .iter()
                        .position(|h| matches!(h.ip, Some(IpAddr::V4(_))))
                })
                .flatten();
            let _ = find_or_create_ip_peer(
                &mut self.hosts,
                &mut self.ip_primary_host,
                exclude,
                false,
                self.v4_fallback_mac.unwrap_or([0; 6]),
                self.v4_fallback_l3_only,
            );
        }

        let v6_count = self
            .hosts
            .iter()
            .filter(|h| matches!(h.ip, Some(IpAddr::V6(_))))
            .count();
        if self.v6_saw_neither && v6_count == 0 {
            let first = find_or_create_ip_peer(
                &mut self.hosts,
                &mut self.ip_primary_host,
                None,
                true,
                self.v6_fallback_mac.unwrap_or([0; 6]),
                self.v6_fallback_l3_only,
            );
            let _ = find_or_create_ip_peer(
                &mut self.hosts,
                &mut self.ip_primary_host,
                Some(first),
                true,
                [0; 6],
                self.v6_fallback_l3_only,
            );
        } else if (self.v6_saw_one_missing || self.v6_saw_neither) && v6_count < 2 {
            let exclude = (v6_count == 1)
                .then(|| {
                    self.hosts
                        .iter()
                        .position(|h| matches!(h.ip, Some(IpAddr::V6(_))))
                })
                .flatten();
            let _ = find_or_create_ip_peer(
                &mut self.hosts,
                &mut self.ip_primary_host,
                exclude,
                true,
                self.v6_fallback_mac.unwrap_or([0; 6]),
                self.v6_fallback_l3_only,
            );
        }

        let l2_count = self.hosts.iter().filter(|h| h.ip.is_none()).count();
        if self.l2_saw_neither && l2_count == 0 {
            let first = find_or_create_l2_peer(&mut self.hosts, &mut self.mac_to_l2_host, None);
            let _ = find_or_create_l2_peer(&mut self.hosts, &mut self.mac_to_l2_host, Some(first));
        } else if (self.l2_saw_one_missing || self.l2_saw_neither) && l2_count < 2 {
            let exclude = (l2_count == 1)
                .then(|| self.hosts.iter().position(|h| h.ip.is_none()))
                .flatten();
            let _ = find_or_create_l2_peer(&mut self.hosts, &mut self.mac_to_l2_host, exclude);
        }
    }

    /// Resolves caller/callee indices, direction arrow, and explicit MAC overrides for one packet in Pass 2.
    pub(crate) fn resolve_packet(&mut self, packet: &DissectedPacket) -> ResolvedFrameEndpoints {
        let is_ip_domain = packet.has_ip_header
            || packet.dissection.protocol == Protocol::Arp
            || (packet.dissection.protocol == Protocol::Vtp && packet.src_ip.is_some());
        let (src_idx, dst_idx) = if is_ip_domain {
            let is_v6 = matches!(packet.src_ip, Some(IpAddr::V6(_)))
                || matches!(packet.dst_ip, Some(IpAddr::V6(_)));
            let src_index_opt = packet
                .src_ip
                .filter(|&ip| is_unicast_ip(ip))
                .and_then(|ip| {
                    (!packet.is_l3_only && is_unicast_mac(packet.src_mac))
                        .then(|| self.ip_mac_to_host.get(&(ip, packet.src_mac)).copied())
                        .flatten()
                        .or_else(|| self.ip_primary_host.get(&ip).copied())
                });
            let dst_index_opt = packet
                .dst_ip
                .filter(|&ip| is_unicast_ip(ip))
                .and_then(|ip| {
                    (!packet.is_l3_only && packet.has_dst_mac && is_unicast_mac(packet.dst_mac))
                        .then(|| self.ip_mac_to_host.get(&(ip, packet.dst_mac)).copied())
                        .flatten()
                        .or_else(|| self.ip_primary_host.get(&ip).copied())
                });
            match (src_index_opt, dst_index_opt) {
                (Some(source_index), Some(destination_index))
                    if source_index != destination_index =>
                {
                    (source_index, destination_index)
                }
                (Some(source_index), _) => {
                    let destination_index = find_or_create_ip_peer(
                        &mut self.hosts,
                        &mut self.ip_primary_host,
                        Some(source_index),
                        is_v6,
                        packet.dst_mac,
                        packet.is_l3_only,
                    );
                    (source_index, destination_index)
                }
                (None, Some(destination_index)) => {
                    let source_index = find_or_create_ip_peer(
                        &mut self.hosts,
                        &mut self.ip_primary_host,
                        Some(destination_index),
                        is_v6,
                        packet.src_mac,
                        packet.is_l3_only,
                    );
                    (source_index, destination_index)
                }
                (None, None) => {
                    let source_index = find_or_create_ip_peer(
                        &mut self.hosts,
                        &mut self.ip_primary_host,
                        None,
                        is_v6,
                        packet.src_mac,
                        packet.is_l3_only,
                    );
                    let destination_index = find_or_create_ip_peer(
                        &mut self.hosts,
                        &mut self.ip_primary_host,
                        Some(source_index),
                        is_v6,
                        packet.dst_mac,
                        packet.is_l3_only,
                    );
                    (source_index, destination_index)
                }
            }
        } else {
            let src_index_opt = is_unicast_mac(packet.src_mac)
                .then(|| self.mac_to_l2_host.get(&packet.src_mac).copied())
                .flatten();
            let dst_index_opt = (packet.has_dst_mac && is_unicast_mac(packet.dst_mac))
                .then(|| self.mac_to_l2_host.get(&packet.dst_mac).copied())
                .flatten();
            match (src_index_opt, dst_index_opt) {
                (Some(source_index), Some(destination_index))
                    if source_index != destination_index =>
                {
                    (source_index, destination_index)
                }
                (Some(source_index), _) => {
                    let destination_index = find_or_create_l2_peer(
                        &mut self.hosts,
                        &mut self.mac_to_l2_host,
                        Some(source_index),
                    );
                    (source_index, destination_index)
                }
                (None, Some(destination_index)) => {
                    let source_index = find_or_create_l2_peer(
                        &mut self.hosts,
                        &mut self.mac_to_l2_host,
                        Some(destination_index),
                    );
                    (source_index, destination_index)
                }
                (None, None) => {
                    let source_index =
                        find_or_create_l2_peer(&mut self.hosts, &mut self.mac_to_l2_host, None);
                    let destination_index = find_or_create_l2_peer(
                        &mut self.hosts,
                        &mut self.mac_to_l2_host,
                        Some(source_index),
                    );
                    (source_index, destination_index)
                }
            }
        };

        let unordered_key = if src_idx <= dst_idx {
            (src_idx, dst_idx)
        } else {
            (dst_idx, src_idx)
        };
        let &mut (caller_idx, callee_idx) = self
            .pair_initiators
            .entry(unordered_key)
            .or_insert((src_idx, dst_idx));
        let direction = if src_idx == caller_idx {
            Direction::LeftToRight
        } else {
            Direction::RightToLeft
        };
        let (synth_src, synth_dst) = predict_synthesized_macs(
            packet,
            caller_idx,
            callee_idx,
            &self.hosts[caller_idx],
            &self.hosts[callee_idx],
            direction,
        );
        let emit_src_mac =
            (!packet.is_l3_only && packet.src_mac != synth_src).then_some(packet.src_mac);
        let emit_dst_mac =
            (!packet.is_l3_only && packet.has_dst_mac && packet.dst_mac != synth_dst)
                .then_some(packet.dst_mac);
        ResolvedFrameEndpoints {
            caller_idx,
            callee_idx,
            dir: direction,
            emit_src_mac,
            emit_dst_mac,
        }
    }
}

/// A single network endpoint discovered from the packet capture and emitted as a `host` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredHost {
    /// Canonical lowercase identifier (`"host1"`, `"host2"`, ...).
    pub name: String,
    /// Unicast IPv4 or IPv6 address for IP-capable hosts, or `None` for pure-L2 MAC-only hosts.
    pub ip: Option<IpAddr>,
    /// Dominant unicast MAC address observed on Ethernet, or `None` for L3-only captures.
    pub mac: Option<[u8; 6]>,
}

/// Resolved caller/callee host indices, statement direction, and explicit MAC overrides for a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedFrameEndpoints {
    /// Index into [`CaptureTopology::hosts`] for the left-hand (`caller`) endpoint.
    pub caller_idx: usize,
    /// Index into [`CaptureTopology::hosts`] for the right-hand (`callee`) endpoint.
    pub callee_idx: usize,
    /// Frame direction relative to `caller_idx` and `callee_idx` (`->` or `<-`).
    pub dir: Direction,
    /// Explicit `srcmac` modifier when the wire source MAC differs from compiler synthesis.
    pub emit_src_mac: Option<[u8; 6]>,
    /// Explicit `dstmac` modifier when the wire destination MAC differs from compiler synthesis.
    pub emit_dst_mac: Option<[u8; 6]>,
}

/// Complete host table and per-frame endpoint resolution produced by [`build_topology`].
#[derive(Debug, Clone)]
pub(crate) struct CaptureTopology {
    /// Ordered list of discovered `host1`, `host2`, ... definitions.
    pub hosts: Vec<DiscoveredHost>,
    /// Per-packet resolved endpoints (1-to-1 with the input `packets` slice).
    pub frame_endpoints: Vec<ResolvedFrameEndpoints>,
}

/// Returns `true` if `ip` is a routable/link-local unicast IPv4 or IPv6 host address
/// (excluding unspecified `0.0.0.0`/`::`, broadcast `255.255.255.255`, and multicast `224.0.0.0/4`/`ff00::/8`).
pub(crate) fn is_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => !ipv4.is_unspecified() && !ipv4.is_broadcast() && !ipv4.is_multicast(),
        IpAddr::V6(ipv6) => !ipv6.is_unspecified() && !ipv6.is_multicast(),
    }
}

/// Returns `true` if `mac` is a non-zero individual (unicast) IEEE 802 MAC address
/// (bit 0 of byte 0 is `0`, excluding broadcast `ff:ff:ff:ff:ff:ff` and multicast `01:80:c2:*`, `01:00:5e:*`, `33:33:*`).
pub(crate) fn is_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0, 0, 0, 0, 0, 0] && (mac[0] & 0x01) == 0
}

/// Mirrors `src/backend/mod.rs::derive_host_mac` to predict the Ethernet MAC address that FrameAssembly
/// will synthesize for an endpoint at zero-based declaration index `host_index` when `stmt_mac` is `None`.
pub(crate) fn derive_host_mac(
    host_mac: Option<[u8; 6]>,
    stmt_mac: Option<[u8; 6]>,
    ip: Option<IpAddr>,
    host_index: usize,
) -> [u8; 6] {
    if let Some(mac) = stmt_mac {
        return mac;
    }
    if let Some(mac) = host_mac {
        return mac;
    }
    match ip {
        Some(IpAddr::V4(ipv4)) if ipv4.is_broadcast() => {
            return [0xFF; 6];
        }
        Some(IpAddr::V6(ipv6)) if ipv6.octets()[0] == 0xFF => {
            let octets = ipv6.octets();
            return [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]];
        }
        Some(IpAddr::V4(ipv4)) if (224..=239).contains(&ipv4.octets()[0]) => {
            let octets = ipv4.octets();
            return [0x01, 0x00, 0x5E, octets[1] & 0x7F, octets[2], octets[3]];
        }
        _ => {}
    }
    let id_bytes = (host_index as u32).saturating_add(1).to_be_bytes();
    [
        0x00,
        0x00,
        id_bytes[0],
        id_bytes[1],
        id_bytes[2],
        id_bytes[3],
    ]
}

/// Mirrors `src/backend/mod.rs::derive_mac` using legacy `(is_caller)` ordering (`host1`/`host2`).
#[allow(
    dead_code,
    reason = "legacy caller/callee MAC derivation wrapper retained for parity checks"
)]
pub(crate) fn derive_mac(
    host_mac: Option<[u8; 6]>,
    stmt_mac: Option<[u8; 6]>,
    ip: Option<IpAddr>,
    is_caller: bool,
) -> [u8; 6] {
    derive_host_mac(host_mac, stmt_mac, ip, usize::from(!is_caller))
}

/// Predicts the `(src_mac, dst_mac)` that FrameAssembly's forward compiler will emit for `packet`
/// when `srcmac` and `dstmac` modifiers are omitted.
fn predict_synthesized_macs(
    packet: &DissectedPacket,
    caller_idx: usize,
    callee_idx: usize,
    caller_host: &DiscoveredHost,
    callee_host: &DiscoveredHost,
    direction: Direction,
) -> ([u8; 6], [u8; 6]) {
    let (src_host, dst_host, src_idx, dst_idx) = match direction {
        Direction::LeftToRight => (caller_host, callee_host, caller_idx, callee_idx),
        Direction::RightToLeft => (callee_host, caller_host, callee_idx, caller_idx),
    };

    let synth_src = derive_host_mac(src_host.mac, None, src_host.ip, src_idx);
    let synth_dst = match packet.dissection.protocol {
        Protocol::Lldp => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e],
        Protocol::Stp => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
        Protocol::Lacp => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02],
        Protocol::Eapol => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03],
        Protocol::Cdp | Protocol::Udld | Protocol::Vtp | Protocol::Dtp => {
            [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc]
        }
        Protocol::Prp => [0x01, 0x15, 0x4e, 0x00, 0x01, 0x00],
        Protocol::Mrp => [0x01, 0x15, 0x4e, 0x00, 0x00, 0x01],
        Protocol::Epl => [0x01, 0x11, 0x1e, 0x00, 0x00, 0x01],
        Protocol::Sercosiii | Protocol::Gptp => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e],
        Protocol::Avtp => [0x91, 0xe0, 0xf0, 0x01, 0x00, 0x00],
        Protocol::Mka => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03],
        Protocol::Efmoam => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02],
        Protocol::Fip => [0x01, 0x10, 0x18, 0x01, 0x00, 0x01],
        Protocol::Fcoe => {
            let mut destination_id: u32 = 0x010101;
            let mut token_iter = packet.dissection.tokens.split_whitespace();
            while let Some(token) = token_iter.next() {
                if token == "did"
                    && let Some(value) = token_iter.next()
                {
                    let parsed = value
                        .strip_prefix("0x")
                        .or_else(|| value.strip_prefix("0X"))
                        .and_then(|hex_digits| u32::from_str_radix(hex_digits, 16).ok())
                        .or_else(|| value.parse::<u32>().ok());
                    if let Some(parsed_id) = parsed {
                        destination_id = parsed_id;
                    }
                    break;
                }
            }
            let did_bytes = (destination_id & 0x00FF_FFFF).to_be_bytes();
            [0x0e, 0xfc, 0x00, did_bytes[1], did_bytes[2], did_bytes[3]]
        }
        Protocol::Isis => {
            if matches!(
                packet.dissection.tokens.split_whitespace().nth(1),
                Some("l2iih" | "l2lsp" | "l2csnp" | "l2psnp")
            ) {
                [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15]
            } else {
                [0x01, 0x80, 0xc2, 0x00, 0x00, 0x14]
            }
        }
        Protocol::Pfc => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x01],
        Protocol::Pppoe => {
            if matches!(
                packet.dissection.tokens.split_whitespace().nth(1),
                Some("pado" | "padr" | "pads" | "padt" | "session")
            ) {
                derive_host_mac(dst_host.mac, None, dst_host.ip, dst_idx)
            } else {
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
            }
        }
        Protocol::Goose => [0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01],
        Protocol::Sv => [0x01, 0x0c, 0xcd, 0x04, 0x00, 0x01],
        Protocol::Cfm => [0x01, 0x80, 0xc2, 0x00, 0x00, 0x30],
        Protocol::Arp => {
            let is_reply = packet
                .dissection
                .tokens
                .split_whitespace()
                .any(|token| token == "reply");
            let is_gratuitous = packet
                .dissection
                .tokens
                .split_whitespace()
                .any(|token| token == "gratuitous");
            if is_reply && !is_gratuitous {
                derive_host_mac(dst_host.mac, None, dst_host.ip, dst_idx)
            } else {
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
            }
        }
        Protocol::Ndp
        | Protocol::Igmp
        | Protocol::Mld
        | Protocol::Ospf
        | Protocol::Rip
        | Protocol::Vrrp
        | Protocol::Hsrp
        | Protocol::Mdns => derive_host_mac(None, None, packet.dst_ip, dst_idx),
        Protocol::Pim
        | Protocol::Glbp
        | Protocol::Llmnr
        | Protocol::Wsdiscovery
        | Protocol::Eigrp
        | Protocol::Babel => {
            let is_multicast = match packet.dst_ip {
                Some(IpAddr::V4(ipv4)) => ipv4.is_multicast(),
                Some(IpAddr::V6(ipv6)) => ipv6.is_multicast(),
                None => false,
            };
            if is_multicast {
                derive_host_mac(None, None, packet.dst_ip, dst_idx)
            } else {
                derive_host_mac(dst_host.mac, None, dst_host.ip, dst_idx)
            }
        }
        Protocol::Ssdp => {
            let is_notify = packet
                .dissection
                .tokens
                .split_whitespace()
                .any(|token| token == "notify");
            let is_msearch = !packet
                .dissection
                .tokens
                .split_whitespace()
                .any(|token| token == "response");
            if is_notify || is_msearch {
                derive_host_mac(None, None, packet.dst_ip, dst_idx)
            } else {
                derive_host_mac(dst_host.mac, None, dst_host.ip, dst_idx)
            }
        }
        _ => derive_host_mac(dst_host.mac, None, dst_host.ip, dst_idx),
    };

    (synth_src, synth_dst)
}

/// Registers an observed `(ip, mac)` host identity, creating distinct `hostN` entries whenever a
/// unicast IP appears with a different real unicast MAC while upgrading MAC-less broadcast/L3 hosts.
fn register_ip_host(
    hosts: &mut Vec<DiscoveredHost>,
    ip_mac_to_host: &mut HashMap<(IpAddr, [u8; 6]), usize>,
    ip_primary_host: &mut HashMap<IpAddr, usize>,
    ip: IpAddr,
    observed_mac: [u8; 6],
    is_l3_only: bool,
) {
    let unicast_mac = (!is_l3_only && is_unicast_mac(observed_mac)).then_some(observed_mac);
    if let Some(umac) = unicast_mac {
        if ip_mac_to_host.contains_key(&(ip, umac)) {
            return;
        }
        if let Some(&primary_idx) = ip_primary_host.get(&ip)
            && hosts[primary_idx].mac.is_none()
        {
            hosts[primary_idx].mac = Some(umac);
            ip_mac_to_host.insert((ip, umac), primary_idx);
            return;
        }
        let new_idx = hosts.len();
        hosts.push(DiscoveredHost {
            name: format!("host{}", new_idx + 1),
            ip: Some(ip),
            mac: Some(umac),
        });
        ip_mac_to_host.insert((ip, umac), new_idx);
        ip_primary_host.entry(ip).or_insert(new_idx);
    } else {
        ip_primary_host.entry(ip).or_insert_with(|| {
            let new_idx = hosts.len();
            hosts.push(DiscoveredHost {
                name: format!("host{}", new_idx + 1),
                ip: Some(ip),
                mac: None,
            });
            new_idx
        });
    }
}

/// Discovers network hosts and resolves per-packet directional endpoints across `packets`.
pub(crate) fn build_topology(packets: &[DissectedPacket]) -> CaptureTopology {
    if packets.is_empty() {
        return CaptureTopology {
            hosts: Vec::new(),
            frame_endpoints: Vec::new(),
        };
    }

    let mut hosts: Vec<DiscoveredHost> = Vec::new();
    let mut ip_mac_to_host: HashMap<(IpAddr, [u8; 6]), usize> = HashMap::new();
    let mut ip_primary_host: HashMap<IpAddr, usize> = HashMap::new();
    let mut mac_to_l2_host: HashMap<[u8; 6], usize> = HashMap::new();

    // Pass 1: Discover all unique `(ip, unicast_mac)` and pure-L2 MAC-only hosts in first-appearance order.
    for packet in packets {
        let is_ip_domain = packet.has_ip_header
            || packet.dissection.protocol == Protocol::Arp
            || (packet.dissection.protocol == Protocol::Vtp && packet.src_ip.is_some());
        if is_ip_domain {
            if let Some(src_ip) = packet.src_ip
                && is_unicast_ip(src_ip)
            {
                register_ip_host(
                    &mut hosts,
                    &mut ip_mac_to_host,
                    &mut ip_primary_host,
                    src_ip,
                    packet.src_mac,
                    packet.is_l3_only,
                );
            }
            if let Some(dst_ip) = packet.dst_ip
                && is_unicast_ip(dst_ip)
            {
                // `LINUX_SLL`/`LINUX_SLL2` lack a destination MAC (`!packet.has_dst_mac`), and `Protocol::Ndp`
                // writes a synthetic `00:00:00:00:00:02` L2 destination on unicast targets; do not split an IP
                // onto a second host for a synthetic placeholder MAC.
                let effective_dst_mac = if !packet.has_dst_mac
                    || (packet.dissection.protocol == Protocol::Ndp
                        && packet.dst_mac == [0, 0, 0, 0, 0, 2])
                {
                    [0; 6]
                } else {
                    packet.dst_mac
                };
                register_ip_host(
                    &mut hosts,
                    &mut ip_mac_to_host,
                    &mut ip_primary_host,
                    dst_ip,
                    effective_dst_mac,
                    packet.is_l3_only,
                );
            }
        } else {
            if is_unicast_mac(packet.src_mac) {
                mac_to_l2_host.entry(packet.src_mac).or_insert_with(|| {
                    let new_idx = hosts.len();
                    hosts.push(DiscoveredHost {
                        name: format!("host{}", new_idx + 1),
                        ip: None,
                        mac: Some(packet.src_mac),
                    });
                    new_idx
                });
            }
            if packet.has_dst_mac && is_unicast_mac(packet.dst_mac) {
                mac_to_l2_host.entry(packet.dst_mac).or_insert_with(|| {
                    let new_idx = hosts.len();
                    hosts.push(DiscoveredHost {
                        name: format!("host{}", new_idx + 1),
                        ip: None,
                        mac: Some(packet.dst_mac),
                    });
                    new_idx
                });
            }
        }
    }

    // Pass 2: Resolve `(src_idx, dst_idx)` for each packet, matching `(ip, unicast_mac)` first and
    // synthesizing fallback peer hosts only when broadcast/multicast/unspecified frames lack a same-family peer.
    let mut pair_initiators: HashMap<(usize, usize), (usize, usize)> = HashMap::new();
    let mut frame_endpoints = Vec::with_capacity(packets.len());

    for packet in packets {
        let is_ip_domain = packet.has_ip_header
            || packet.dissection.protocol == Protocol::Arp
            || (packet.dissection.protocol == Protocol::Vtp && packet.src_ip.is_some());
        let (src_idx, dst_idx) = if is_ip_domain {
            let is_v6 = matches!(packet.src_ip, Some(IpAddr::V6(_)))
                || matches!(packet.dst_ip, Some(IpAddr::V6(_)));
            let src_index_opt = packet
                .src_ip
                .filter(|&ip| is_unicast_ip(ip))
                .and_then(|ip| {
                    (!packet.is_l3_only && is_unicast_mac(packet.src_mac))
                        .then(|| ip_mac_to_host.get(&(ip, packet.src_mac)).copied())
                        .flatten()
                        .or_else(|| ip_primary_host.get(&ip).copied())
                });
            let dst_index_opt = packet
                .dst_ip
                .filter(|&ip| is_unicast_ip(ip))
                .and_then(|ip| {
                    (!packet.is_l3_only && packet.has_dst_mac && is_unicast_mac(packet.dst_mac))
                        .then(|| ip_mac_to_host.get(&(ip, packet.dst_mac)).copied())
                        .flatten()
                        .or_else(|| ip_primary_host.get(&ip).copied())
                });

            match (src_index_opt, dst_index_opt) {
                (Some(source_index), Some(destination_index))
                    if source_index != destination_index =>
                {
                    (source_index, destination_index)
                }
                (Some(source_index), _) => {
                    let destination_index = find_or_create_ip_peer(
                        &mut hosts,
                        &mut ip_primary_host,
                        Some(source_index),
                        is_v6,
                        packet.dst_mac,
                        packet.is_l3_only,
                    );
                    (source_index, destination_index)
                }
                (None, Some(destination_index)) => {
                    let source_index = find_or_create_ip_peer(
                        &mut hosts,
                        &mut ip_primary_host,
                        Some(destination_index),
                        is_v6,
                        packet.src_mac,
                        packet.is_l3_only,
                    );
                    (source_index, destination_index)
                }
                (None, None) => {
                    let source_index = find_or_create_ip_peer(
                        &mut hosts,
                        &mut ip_primary_host,
                        None,
                        is_v6,
                        packet.src_mac,
                        packet.is_l3_only,
                    );
                    let destination_index = find_or_create_ip_peer(
                        &mut hosts,
                        &mut ip_primary_host,
                        Some(source_index),
                        is_v6,
                        packet.dst_mac,
                        packet.is_l3_only,
                    );
                    (source_index, destination_index)
                }
            }
        } else {
            let src_index_opt = is_unicast_mac(packet.src_mac)
                .then(|| mac_to_l2_host.get(&packet.src_mac).copied())
                .flatten();
            let dst_index_opt = (packet.has_dst_mac && is_unicast_mac(packet.dst_mac))
                .then(|| mac_to_l2_host.get(&packet.dst_mac).copied())
                .flatten();

            match (src_index_opt, dst_index_opt) {
                (Some(source_index), Some(destination_index))
                    if source_index != destination_index =>
                {
                    (source_index, destination_index)
                }
                (Some(source_index), _) => {
                    let destination_index =
                        find_or_create_l2_peer(&mut hosts, &mut mac_to_l2_host, Some(source_index));
                    (source_index, destination_index)
                }
                (None, Some(destination_index)) => {
                    let source_index = find_or_create_l2_peer(
                        &mut hosts,
                        &mut mac_to_l2_host,
                        Some(destination_index),
                    );
                    (source_index, destination_index)
                }
                (None, None) => {
                    let source_index =
                        find_or_create_l2_peer(&mut hosts, &mut mac_to_l2_host, None);
                    let destination_index =
                        find_or_create_l2_peer(&mut hosts, &mut mac_to_l2_host, Some(source_index));
                    (source_index, destination_index)
                }
            }
        };

        let unordered_key = if src_idx <= dst_idx {
            (src_idx, dst_idx)
        } else {
            (dst_idx, src_idx)
        };
        let &mut (caller_idx, callee_idx) = pair_initiators
            .entry(unordered_key)
            .or_insert((src_idx, dst_idx));
        let direction = if src_idx == caller_idx {
            Direction::LeftToRight
        } else {
            Direction::RightToLeft
        };

        let (synth_src, synth_dst) = predict_synthesized_macs(
            packet,
            caller_idx,
            callee_idx,
            &hosts[caller_idx],
            &hosts[callee_idx],
            direction,
        );
        let emit_src_mac =
            (!packet.is_l3_only && packet.src_mac != synth_src).then_some(packet.src_mac);
        let emit_dst_mac =
            (!packet.is_l3_only && packet.has_dst_mac && packet.dst_mac != synth_dst)
                .then_some(packet.dst_mac);

        frame_endpoints.push(ResolvedFrameEndpoints {
            caller_idx,
            callee_idx,
            dir: direction,
            emit_src_mac,
            emit_dst_mac,
        });
    }

    CaptureTopology {
        hosts,
        frame_endpoints,
    }
}

/// Finds an existing IP host of the matching address family (`is_v6`) distinct from `exclude_idx`,
/// or synthesizes a new peer IP host when fewer than two hosts of that family exist in the capture.
fn find_or_create_ip_peer(
    hosts: &mut Vec<DiscoveredHost>,
    ip_primary_host: &mut HashMap<IpAddr, usize>,
    exclude_idx: Option<usize>,
    is_v6: bool,
    observed_mac: [u8; 6],
    is_l3_only: bool,
) -> usize {
    // 1. Prefer an existing same-family host whose MAC matches `observed_mac` (when unicast).
    if is_unicast_mac(observed_mac)
        && let Some((index, _)) = hosts.iter().enumerate().find(|(host_index, host)| {
            Some(*host_index) != exclude_idx
                && host.ip.is_some_and(|ip| ip.is_ipv6() == is_v6)
                && host.mac == Some(observed_mac)
        })
    {
        return index;
    }

    // 2. Otherwise pick the first existing same-family host distinct from `exclude_idx`.
    if let Some((index, _)) = hosts.iter().enumerate().find(|(host_index, host)| {
        Some(*host_index) != exclude_idx && host.ip.is_some_and(|ip| ip.is_ipv6() == is_v6)
    }) {
        return index;
    }

    // 3. No peer host of this IP family exists yet; synthesize a deterministic RFC 5737 / RFC 3849 peer.
    let mut candidate_idx = 254u16;
    let new_ip = loop {
        let ip = if is_v6 {
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, candidate_idx))
        } else {
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, (candidate_idx & 0xff) as u8))
        };
        if !ip_primary_host.contains_key(&ip) {
            break ip;
        }
        candidate_idx = candidate_idx.wrapping_sub(1).max(1);
    };

    let new_idx = hosts.len();
    let mac = if is_l3_only {
        None
    } else if is_unicast_mac(observed_mac) {
        Some(observed_mac)
    } else {
        Some(derive_host_mac(None, None, Some(new_ip), new_idx))
    };
    hosts.push(DiscoveredHost {
        name: format!("host{}", new_idx + 1),
        ip: Some(new_ip),
        mac,
    });
    ip_primary_host.insert(new_ip, new_idx);
    new_idx
}

/// Finds an existing pure-L2 MAC-only host distinct from `exclude_idx`, or synthesizes one.
fn find_or_create_l2_peer(
    hosts: &mut Vec<DiscoveredHost>,
    mac_to_l2_host: &mut HashMap<[u8; 6], usize>,
    exclude_idx: Option<usize>,
) -> usize {
    if let Some((index, _)) = hosts
        .iter()
        .enumerate()
        .find(|(host_index, host)| Some(*host_index) != exclude_idx && host.ip.is_none())
    {
        return index;
    }

    let start = if exclude_idx.is_none() { 1u32 } else { 2u32 };
    let mut mac = [0x02, 0x00, 0x00, 0x00, 0x00, start as u8];
    for candidate_id in start..=u32::MAX {
        let candidate = [
            0x02,
            0x00,
            (candidate_id >> 24) as u8,
            (candidate_id >> 16) as u8,
            (candidate_id >> 8) as u8,
            candidate_id as u8,
        ];
        if !mac_to_l2_host.contains_key(&candidate)
            && !hosts.iter().any(|host| host.mac == Some(candidate))
        {
            mac = candidate;
            break;
        }
    }

    let new_idx = hosts.len();
    hosts.push(DiscoveredHost {
        name: format!("host{}", new_idx + 1),
        ip: None,
        mac: Some(mac),
    });
    mac_to_l2_host.insert(mac, new_idx);
    new_idx
}

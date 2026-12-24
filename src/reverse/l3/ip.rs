//! IPv4 Layer 3 header extraction (RFC 791 / RFC 2474 / RFC 3168) for PCAP-to-`.frasm` decompilation.
//!
//! This module implements fuzz-safe IPv4 header parsing ([`extract_ipv4_l3`]) and `.frasm` Layer 3
//! modifier emission for FrameAssembly's PCAP and PCAPNG decompiler. It validates the IPv4 version
//! nibble (`4`) and Internet Header Length (`IHL >= 20`), clamps the packet slice to Total Length,
//! inspects IP options for RFC 2113 Router Alert (`0x94`), and extracts `src_ip`, `dst_ip`,
//! encapsulated `protocol`, `ttl`, `dscp`, `ecn`, `ipid`, `df`, `mf`, and `fragoffset` alongside
//! the upper-layer payload slice.

use core::net::Ipv4Addr;

use crate::reverse::{be_u16, ipv4_at};

/// Decoded RFC 791 IPv4 Layer 3 header fields and upper-layer payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ipv4HeaderFields<'a> {
    /// Source IPv4 address (`bytes 12..16`).
    pub(crate) src_ip: Ipv4Addr,
    /// Destination IPv4 address (`bytes 16..20`).
    pub(crate) dst_ip: Ipv4Addr,
    /// Upper-layer IP protocol number (`byte 9`).
    pub(crate) protocol: u8,
    /// IPv4 Time To Live (`ttl`, `byte 8`).
    pub(crate) ttl: u8,
    /// 6-bit Differentiated Services Code Point (`dscp`, `byte 1 >> 2`).
    pub(crate) dscp: u8,
    /// 2-bit Explicit Congestion Notification (`ecn`, `byte 1 & 0x03`).
    pub(crate) ecn: u8,
    /// 16-bit IPv4 Identification field (`ipid`, `bytes 4..6`).
    pub(crate) ipid: u16,
    /// Don't Fragment flag (`df`, bit 14 of `bytes 6..8`).
    pub(crate) df: bool,
    /// More Fragments flag (`mf`, bit 13 of `bytes 6..8`).
    pub(crate) mf: bool,
    /// 13-bit Fragment Offset field (`frag_offset`, `bytes 6..8 & 0x1FFF`).
    pub(crate) frag_offset: u16,
    /// RFC 2113 Router Alert IPv4 option (`routeralert`, type `0x94` length `4`).
    pub(crate) router_alert: bool,
    /// Non-zero invalid IPv4 header checksum (`badipchecksum`, excluding NIC TX offload `0x0000`).
    pub(crate) bad_ip_checksum: bool,
    /// Encapsulated upper-layer payload slice following the IPv4 header and options.
    pub(crate) payload: &'a [u8],
}

impl<'a> Ipv4HeaderFields<'a> {
    /// Returns `true` when all IPv4 header fields match FrameAssembly's zeroed overlay inner stub.
    pub(crate) fn is_zero_overlay_stub(&self) -> bool {
        self.src_ip.is_unspecified()
            && self.dst_ip.is_unspecified()
            && self.protocol == 0
            && self.ttl == 0
            && self.dscp == 0
            && self.ecn == 0
            && self.ipid == 0
            && !self.df
            && !self.mf
            && self.frag_offset == 0
            && !self.router_alert
    }
}

/// Extracts RFC 791 IPv4 Layer 3 header fields (`ttl`, `dscp`, `ecn`, `ipid`, `df`, `mf`,
/// `frag_offset`, `router_alert`), endpoint addresses, protocol number, and upper-layer payload.
pub(crate) fn extract_ipv4_l3(b: &[u8], is_truncated: bool) -> Option<Ipv4HeaderFields<'_>> {
    if b.len() < 20 || (b[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((b[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > b.len() {
        return None;
    }
    let mut router_alert = false;
    let mut opt_off = 20usize;
    while opt_off < ihl {
        let opt = b[opt_off];
        if opt == 0 {
            break;
        }
        if opt == 1 {
            opt_off += 1;
            continue;
        }
        if opt_off + 2 > ihl {
            break;
        }
        let opt_len = usize::from(b[opt_off + 1]);
        if opt_len < 2 || opt_off + opt_len > ihl {
            break;
        }
        if opt == 0x94 && opt_len >= 4 {
            router_alert = true;
        }
        opt_off += opt_len;
    }
    let total_len = be_u16(b, 2) as usize;
    let pkt_end = if total_len >= ihl && total_len <= b.len() {
        total_len
    } else {
        b.len()
    };
    let flags_frag = be_u16(b, 6);
    let wire_csum = be_u16(b, 10);
    let expected_csum = crate::packet::internet_checksum(&[&b[..10], &[0, 0], &b[12..ihl]]);
    let bad_ip_checksum = !is_truncated && wire_csum != 0 && wire_csum != expected_csum;
    Some(Ipv4HeaderFields {
        src_ip: ipv4_at(b, 12),
        dst_ip: ipv4_at(b, 16),
        protocol: b[9],
        ttl: b[8],
        dscp: b[1] >> 2,
        ecn: b[1] & 0x03,
        ipid: be_u16(b, 4),
        df: (flags_frag & 0x4000) != 0,
        mf: (flags_frag & 0x2000) != 0,
        frag_offset: flags_frag & 0x1FFF,
        router_alert,
        bad_ip_checksum,
        payload: &b[ihl..pkt_end],
    })
}

//! Extended linktype normalizers (22 normalized linktype families) and frame unbundling/splitting helpers
//! for Stage 1 of the FrameAssembly reverse decompiler.

use alloc::vec::Vec;
use core::net::IpAddr;
use pcap_file::DataLink;

use crate::builders::carriers::crc32c;
use crate::reverse::container::NormalizedFrame;
use crate::reverse::{be_u16, be_u32, ipv4_at, ipv6_at};

/// Maximum recursion depth for nested encapsulations (`PKTAP`, `PPI`).
const MAX_ENCAP_DEPTH: usize = 4;

/// Maximum per-segment TCP payload bytes when splitting TSO/GRO super-frames (`<= 64,000B`).
const MAX_TCP_TSO_SEG_BYTES: usize = 64_000;

/// Maximum number of bundled chunks or coalesced TCP records unbundled from a single packet.
const MAX_UNBUNDLE_ITEMS: usize = 32;

/// Wraps an L3 IPv4/IPv6 slice inside a synthetic 14-byte Ethernet II header.
fn wrap_ip_eth(raw: &[u8], forced_et: Option<u16>) -> (Vec<u8>, bool, bool) {
    let et = forced_et.unwrap_or_else(|| match raw.first().map(|b| b >> 4) {
        Some(6) => 0x86DD,
        _ => 0x0800,
    });
    let mut eth = Vec::with_capacity(14 + raw.len());
    eth.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x02]);
    eth.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    eth.extend_from_slice(&et.to_be_bytes());
    eth.extend_from_slice(raw);
    (eth, true, false)
}

/// Wraps a non-IP PPP control/authentication body in a synthetic PPPoE Session (`0x8864`) frame.
fn wrap_pppoe_session(ppp_proto: u16, body: &[u8]) -> (Vec<u8>, bool, bool) {
    let session_payload_len = 2usize.saturating_add(body.len()).min(usize::from(u16::MAX)) as u16;
    let mut eth = Vec::with_capacity(22 + body.len());
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    eth.extend_from_slice(&0x8864u16.to_be_bytes());
    eth.extend_from_slice(&[0x11, 0x00, 0x00, 0x01]);
    eth.extend_from_slice(&session_payload_len.to_be_bytes());
    eth.extend_from_slice(&ppp_proto.to_be_bytes());
    eth.extend_from_slice(body);
    (eth, true, false)
}

/// Wraps an encrypted/mgmt/ctrl IEEE 802.11 frame inside TZSP (`UDP 37008`, `encap = 18`).
fn wrap_tzsp_wlan(wlan_bytes: &[u8]) -> (Vec<u8>, bool, bool) {
    let tzsp_len = 5usize.saturating_add(wlan_bytes.len());
    let udp_len = 8usize.saturating_add(tzsp_len);
    let ip_len = 20usize.saturating_add(udp_len);
    if ip_len > usize::from(u16::MAX) {
        return wrap_ip_eth(wlan_bytes, Some(0x88B5));
    }
    let mut eth = Vec::with_capacity(14 + ip_len);
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    eth.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    eth.extend_from_slice(&[0x45, 0x00]);
    eth.extend_from_slice(&(ip_len as u16).to_be_bytes());
    eth.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 0x40, 17, 0x00, 0x00]);
    eth.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    let ip_csum = crate::packet::internet_checksum(&[&eth[14..34]]);
    eth[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    // UDP header
    eth.extend_from_slice(&12345u16.to_be_bytes());
    eth.extend_from_slice(&37008u16.to_be_bytes());
    eth.extend_from_slice(&(udp_len as u16).to_be_bytes());
    eth.extend_from_slice(&[0x00, 0x00]);
    // TZSP v1 packet received, encap=18 (802.11), tag=1 (END)
    eth.extend_from_slice(&[1, 0, 0, 18, 1]);
    eth.extend_from_slice(wlan_bytes);
    (eth, true, false)
}

/// Normalizes a raw IEEE 802.11 frame (`DLT_IEEE802_11`) to Ethernet II when unencrypted Data+SNAP,
/// or wraps it inside TZSP (`UDP 37008`, `encap = 18`) for `wlan` decompilation otherwise.
fn normalize_ieee802_11(raw: &[u8]) -> (Vec<u8>, bool, bool) {
    if raw.len() < 10 {
        return wrap_tzsp_wlan(raw);
    }
    let fc = u16::from_le_bytes([raw[0], raw[1]]);
    let frame_type = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let protected = (fc & 0x4000) != 0;
    let order = (fc & 0x8000) != 0;

    if frame_type == 2 && !protected {
        let mut hdr_len = 24usize;
        if to_ds && from_ds {
            hdr_len += 6;
        }
        if (subtype & 0x08) != 0 {
            hdr_len += 2;
            if order {
                hdr_len += 4;
            }
        }
        if let Some(llc) = raw.get(hdr_len..hdr_len.saturating_add(8))
            && llc[0..6] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]
            && raw.len() >= 24
        {
            let a1 = [raw[4], raw[5], raw[6], raw[7], raw[8], raw[9]];
            let a2 = [raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]];
            let a3 = [raw[16], raw[17], raw[18], raw[19], raw[20], raw[21]];
            let (dst, src) = match (to_ds, from_ds) {
                (false, false) => (a1, a2),
                (false, true) => (a1, a3),
                (true, false) => (a3, a2),
                (true, true) if raw.len() >= 30 => {
                    (a3, [raw[24], raw[25], raw[26], raw[27], raw[28], raw[29]])
                }
                (true, true) => (a3, a2),
            };
            let inner_et = [llc[6], llc[7]];
            let body = raw.get(hdr_len + 8..).unwrap_or(&[]);
            let mut eth = Vec::with_capacity(14 + body.len());
            eth.extend_from_slice(&dst);
            eth.extend_from_slice(&src);
            eth.extend_from_slice(&inner_et);
            eth.extend_from_slice(body);
            return (eth, false, true);
        }
    }
    wrap_tzsp_wlan(raw)
}

/// Normalizes a PPP payload (with optional `[0xFF, 0x03]` HDLC address/control prefix).
fn normalize_ppp(raw: &[u8]) -> Result<(Vec<u8>, bool, bool), alloc::string::String> {
    let slice = if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0x03 {
        &raw[2..]
    } else {
        raw
    };
    let Some(&first) = slice.first() else {
        return Err(alloc::string::String::from("Truncated PPP frame"));
    };
    let (proto, body) = if (first & 0x01) != 0 {
        (u16::from(first), &slice[1..])
    } else if slice.len() >= 2 {
        (u16::from_be_bytes([slice[0], slice[1]]), &slice[2..])
    } else {
        return Err(alloc::string::String::from(
            "Truncated 2-byte PPP protocol field",
        ));
    };
    match proto {
        0x0021 => Ok(wrap_ip_eth(body, Some(0x0800))),
        0x0057 => Ok(wrap_ip_eth(body, Some(0x86DD))),
        _ => Ok(wrap_pppoe_session(proto, body)),
    }
}

/// Normalizes any of the 13 newly added capture linktypes (returning `None` if not an extended type).
pub(crate) fn normalize_extended_linktype(
    raw: &[u8],
    linktype: DataLink,
    depth: usize,
) -> Result<Option<(Vec<u8>, bool, bool)>, alloc::string::String> {
    if depth >= MAX_ENCAP_DEPTH {
        return Err(alloc::string::String::from(
            "Exceeded maximum linktype encapsulation nesting depth",
        ));
    }
    match linktype {
        DataLink::PKTAP | DataLink::USER2 | DataLink::Unknown(149) => {
            if raw.len() < 16 {
                return Err(alloc::format!(
                    "Truncated PKTAP frame of {} bytes (< 16 bytes)",
                    raw.len()
                ));
            }
            let pth_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            let pth_dlt = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            if pth_len < 16 || pth_len >= raw.len() {
                return Err(alloc::format!(
                    "Invalid PKTAP header length {} for {} byte frame",
                    pth_len,
                    raw.len()
                ));
            }
            let inner = &raw[pth_len..];
            let inner_dlt = DataLink::from(pth_dlt);
            if matches!(inner_dlt, DataLink::ETHERNET) && inner.len() >= 14 {
                return Ok(Some((inner.to_vec(), false, true)));
            }
            if let Some(res) = normalize_extended_linktype(inner, inner_dlt, depth + 1)? {
                return Ok(Some(res));
            }
            Ok(Some(wrap_ip_eth(inner, None)))
        }
        DataLink::NFLOG => {
            if raw.len() < 4 {
                return Err(alloc::format!(
                    "Truncated NFLOG frame of {} bytes (< 4 bytes)",
                    raw.len()
                ));
            }
            let fam = raw[0];
            let mut pos = 4usize;
            while pos.saturating_add(4) <= raw.len() {
                let nla_len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
                let nla_type = u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]) & 0x7FFF;
                if nla_len < 4 || pos.saturating_add(nla_len) > raw.len() {
                    break;
                }
                if nla_type == 9 {
                    let payload = &raw[pos + 4..pos + nla_len];
                    let forced = match fam {
                        2 => Some(0x0800),
                        10 => Some(0x86DD),
                        _ => None,
                    };
                    return Ok(Some(wrap_ip_eth(payload, forced)));
                }
                let padded = (nla_len + 3) & !3;
                pos = pos.saturating_add(padded);
            }
            Err(alloc::string::String::from(
                "NFLOG record missing NFULA_PAYLOAD TLV (type 9)",
            ))
        }
        DataLink::PFLOG => {
            if raw.len() < 4 {
                return Err(alloc::format!(
                    "Truncated PFLOG frame of {} bytes (< 4 bytes)",
                    raw.len()
                ));
            }
            let hdr_len = (usize::from(raw[0]) + 3) & !3;
            let af = raw[1];
            if hdr_len < 4 || hdr_len >= raw.len() {
                return Err(alloc::format!(
                    "Invalid PFLOG header length {} for {} byte frame",
                    hdr_len,
                    raw.len()
                ));
            }
            let forced = match af {
                2 => Some(0x0800),
                10 | 24 | 28 | 30 => Some(0x86DD),
                _ => None,
            };
            Ok(Some(wrap_ip_eth(&raw[hdr_len..], forced)))
        }
        DataLink::ENC => {
            if raw.len() < 12 {
                return Err(alloc::format!(
                    "Truncated ENC frame of {} bytes (< 12 bytes)",
                    raw.len()
                ));
            }
            Ok(Some(wrap_ip_eth(&raw[12..], None)))
        }
        DataLink::IPNET => {
            if raw.len() < 24 {
                return Err(alloc::format!(
                    "Truncated IPNET frame of {} bytes (< 24 bytes)",
                    raw.len()
                ));
            }
            Ok(Some(wrap_ip_eth(&raw[24..], None)))
        }
        DataLink::PPP | DataLink::PPP_HDLC => Ok(Some(normalize_ppp(raw)?)),
        DataLink::PPP_ETHER => {
            if raw.len() < 6 {
                return Err(alloc::format!(
                    "Truncated PPP_ETHER frame of {} bytes (< 6 bytes)",
                    raw.len()
                ));
            }
            let et = if raw[1] == 0x00 { 0x8864u16 } else { 0x8863u16 };
            let mut eth = Vec::with_capacity(14 + raw.len());
            eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
            eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            eth.extend_from_slice(&et.to_be_bytes());
            eth.extend_from_slice(raw);
            Ok(Some((eth, true, false)))
        }
        DataLink::C_HDLC => {
            if raw.len() < 4 {
                return Err(alloc::format!(
                    "Truncated C_HDLC frame of {} bytes (< 4 bytes)",
                    raw.len()
                ));
            }
            let proto = u16::from_be_bytes([raw[2], raw[3]]);
            let body = &raw[4..];
            if proto >= 0x0600 {
                Ok(Some(wrap_ip_eth(body, Some(proto))))
            } else {
                Ok(Some(wrap_pppoe_session(proto, body)))
            }
        }
        DataLink::IEEE802_11 => Ok(Some(normalize_ieee802_11(raw))),
        DataLink::IEEE802_11_RADIOTAP => {
            if raw.len() < 8 {
                return Err(alloc::format!(
                    "Truncated Radiotap frame of {} bytes (< 8 bytes)",
                    raw.len()
                ));
            }
            let it_len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
            if it_len < 8 || it_len >= raw.len() {
                return Err(alloc::format!(
                    "Invalid Radiotap header length {} for {} byte frame",
                    it_len,
                    raw.len()
                ));
            }
            Ok(Some(normalize_ieee802_11(&raw[it_len..])))
        }
        DataLink::IEEE802_11_PRISM => {
            let hdr_len = if raw.len() >= 8 {
                let msg_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
                if (64..raw.len()).contains(&msg_len) {
                    msg_len
                } else {
                    144
                }
            } else {
                144
            };
            if raw.len() <= hdr_len {
                return Err(alloc::format!(
                    "Truncated Prism header frame of {} bytes",
                    raw.len()
                ));
            }
            Ok(Some(normalize_ieee802_11(&raw[hdr_len..])))
        }
        DataLink::IEEE802_11_AVS => {
            if raw.len() < 8 {
                return Err(alloc::format!(
                    "Truncated AVS header frame of {} bytes (< 8 bytes)",
                    raw.len()
                ));
            }
            let hdr_len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
            if hdr_len < 8 || hdr_len >= raw.len() {
                return Err(alloc::format!(
                    "Invalid AVS header length {} for {} byte frame",
                    hdr_len,
                    raw.len()
                ));
            }
            Ok(Some(normalize_ieee802_11(&raw[hdr_len..])))
        }
        DataLink::PPI => {
            if raw.len() < 8 {
                return Err(alloc::format!(
                    "Truncated PPI frame of {} bytes (< 8 bytes)",
                    raw.len()
                ));
            }
            let pph_len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
            let pph_dlt = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            if pph_len < 8 || pph_len >= raw.len() {
                return Err(alloc::format!(
                    "Invalid PPI header length {} for {} byte frame",
                    pph_len,
                    raw.len()
                ));
            }
            let inner = &raw[pph_len..];
            let inner_dlt = DataLink::from(pph_dlt);
            if matches!(inner_dlt, DataLink::ETHERNET) && inner.len() >= 14 {
                return Ok(Some((inner.to_vec(), false, true)));
            }
            if let Some(res) = normalize_extended_linktype(inner, inner_dlt, depth + 1)? {
                return Ok(Some(res));
            }
            Ok(Some(wrap_ip_eth(inner, None)))
        }
        _ => Ok(None),
    }
}

/// Locates the L3 offset and EtherType past Ethernet II, stacked VLAN/QinQ, and MPLS headers.
fn find_ip_header(eth: &[u8]) -> Option<(usize, u16, u8, usize, IpAddr, IpAddr)> {
    if eth.len() < 14 {
        return None;
    }
    let mut off = 12usize;
    let mut et = be_u16(eth, off);
    off += 2;
    let mut tags = 0usize;
    while matches!(et, 0x8100 | 0x88A8 | 0x9100) && tags < 16 && off + 4 <= eth.len() {
        et = be_u16(eth, off + 2);
        off += 4;
        tags += 1;
    }
    if et == 0x0800 && off + 20 <= eth.len() && (eth[off] >> 4) == 4 {
        let ihl = usize::from(eth[off] & 0x0F) * 4;
        if ihl < 20 || off + ihl > eth.len() {
            return None;
        }
        Some((
            off,
            et,
            eth[off + 9],
            off + ihl,
            IpAddr::V4(ipv4_at(eth, off + 12)),
            IpAddr::V4(ipv4_at(eth, off + 16)),
        ))
    } else if et == 0x86DD && off + 40 <= eth.len() && (eth[off] >> 4) == 6 {
        Some((
            off,
            et,
            eth[off + 6],
            off + 40,
            IpAddr::V6(ipv6_at(eth, off + 8)),
            IpAddr::V6(ipv6_at(eth, off + 24)),
        ))
    } else {
        None
    }
}

/// Layer 3/4 header geometry used when rebuilding unbundled or split Ethernet II frames.
#[derive(Clone, Copy)]
struct IpL4FrameCtx {
    /// Byte offset of the IPv4/IPv6 header inside the original Ethernet II frame.
    l3_off: usize,
    /// EtherType (`0x0800` IPv4 or `0x86DD` IPv6).
    et: u16,
    /// Byte offset of the Layer 4 header inside the original Ethernet II frame.
    l4_off: usize,
    /// IPv4 protocol or IPv6 Next Header number (`6` TCP, `132` SCTP).
    proto: u8,
    /// Source IP address for L4 pseudo-header checksum calculation.
    sip: IpAddr,
    /// Destination IP address for L4 pseudo-header checksum calculation.
    dip: IpAddr,
}

/// Rebuilds an Ethernet II frame with updated IP length, IPv4 checksum, and L4 payload + checksum.
fn rebuild_ip_l4_frame(orig: &[u8], ctx: IpL4FrameCtx, l4_bytes: &[u8]) -> Option<Vec<u8>> {
    let IpL4FrameCtx {
        l3_off,
        et,
        l4_off,
        proto,
        sip,
        dip,
    } = ctx;
    let ip_hdr_len = l4_off.checked_sub(l3_off)?;
    let new_ip_total = ip_hdr_len.checked_add(l4_bytes.len())?;
    let mut out = Vec::with_capacity(l4_off + l4_bytes.len());
    out.extend_from_slice(&orig[..l4_off]);
    out.extend_from_slice(l4_bytes);
    if et == 0x0800 {
        let total_u16 = u16::try_from(new_ip_total).ok()?;
        out[l3_off + 2..l3_off + 4].copy_from_slice(&total_u16.to_be_bytes());
        out[l3_off + 10..l3_off + 12].copy_from_slice(&[0, 0]);
        let csum = crate::packet::internet_checksum(&[&out[l3_off..l4_off]]);
        out[l3_off + 10..l3_off + 12].copy_from_slice(&csum.to_be_bytes());
    } else {
        let plen_u16 = u16::try_from(l4_bytes.len()).ok()?;
        out[l3_off + 4..l3_off + 6].copy_from_slice(&plen_u16.to_be_bytes());
    }
    if proto == 6 && l4_bytes.len() >= 20 {
        out[l4_off + 16..l4_off + 18].copy_from_slice(&[0, 0]);
        let csum = crate::packet::l4_pseudo_checksum(
            sip,
            dip,
            6,
            l4_bytes.len(),
            &[&out[l4_off..l4_off + l4_bytes.len()]],
        );
        out[l4_off + 16..l4_off + 18].copy_from_slice(&csum.to_be_bytes());
    } else if proto == 132 && l4_bytes.len() >= 12 {
        out[l4_off + 8..l4_off + 12].copy_from_slice(&[0, 0, 0, 0]);
        let crc = crc32c(&out[l4_off..l4_off + l4_bytes.len()]);
        out[l4_off + 8..l4_off + 12].copy_from_slice(&crc.to_le_bytes());
    }
    Some(out)
}

/// Checks if `tcp_payload` consists of `2..=32` complete length-delimited records for known
/// framing protocols (`TLS`, `BGP`, `Diameter`, `OpenFlow`, `TPKT`, `Modbus/TCP`).
fn split_coalesced_tcp_records(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<Vec<&[u8]>> {
    let is_tls_port = matches!(src_port, 443 | 8443 | 465 | 993 | 995 | 636 | 853)
        || matches!(dst_port, 443 | 8443 | 465 | 993 | 995 | 636 | 853);
    let is_bgp = src_port == 179 || dst_port == 179;
    let is_diam = src_port == 3868 || dst_port == 3868;
    let is_of = matches!(src_port, 6653 | 6633) || matches!(dst_port, 6653 | 6633);
    let is_tpkt = src_port == 102 || dst_port == 102;
    let is_modbus = src_port == 502 || dst_port == 502;
    if !(is_tls_port || is_bgp || is_diam || is_of || is_tpkt || is_modbus) {
        return None;
    }

    let mut slices = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        if slices.len() >= MAX_UNBUNDLE_ITEMS {
            return None;
        }
        let rem = &payload[pos..];
        let rec_len = if is_tls_port
            && rem.len() >= 5
            && matches!(rem[0], 0x14..=0x18)
            && rem[1] == 0x03
            && rem[2] <= 0x04
        {
            5usize.checked_add(usize::from(be_u16(rem, 3)))?
        } else if is_bgp && rem.len() >= 19 && rem[..16].iter().all(|&b| b == 0xFF) {
            let l = usize::from(be_u16(rem, 16));
            if l < 19 {
                return None;
            }
            l
        } else if is_diam && rem.len() >= 20 && rem[0] == 1 {
            let l = (usize::from(rem[1]) << 16) | (usize::from(rem[2]) << 8) | usize::from(rem[3]);
            if l < 20 {
                return None;
            }
            l
        } else if is_of && rem.len() >= 8 && (1..=6).contains(&rem[0]) {
            let l = usize::from(be_u16(rem, 2));
            if l < 8 {
                return None;
            }
            l
        } else if is_tpkt && rem.len() >= 7 && rem[0] == 3 && rem[1] == 0 {
            let l = usize::from(be_u16(rem, 2));
            if l < 7 {
                return None;
            }
            l
        } else if is_modbus && rem.len() >= 8 && rem[2] == 0 && rem[3] == 0 {
            let ulen = usize::from(be_u16(rem, 4));
            if ulen < 2 {
                return None;
            }
            6usize.checked_add(ulen)?
        } else {
            return None;
        };
        if rec_len == 0 || pos.checked_add(rec_len)? > payload.len() {
            return None;
        }
        slices.push(&payload[pos..pos + rec_len]);
        pos += rec_len;
    }
    (slices.len() >= 2 && pos == payload.len()).then_some(slices)
}

/// Expands a normalized frame for:
/// 1. `> 64 KiB` TSO/GRO TCP super-frames into `<= 64,000B` sequential `wait 0ms` segments.
/// 2. Multi-chunk SCTP packets (`2..=32` chunks) into sequential single-chunk `wait 0ms` frames.
/// 3. Exact length-delimited coalesced TCP records (`TLS`, `BGP`, `Diameter`, `OpenFlow`, `TPKT`,
///    `Modbus/TCP`) into sequential `wait 0ms` segments with advancing TCP `seq`.
pub(crate) fn expand_normalized_frame(frame: NormalizedFrame) -> Vec<NormalizedFrame> {
    if frame.is_truncated {
        return alloc::vec![frame];
    }
    let Some((l3_off, et, proto, l4_off, sip, dip)) = find_ip_header(&frame.eth_bytes) else {
        return alloc::vec![frame];
    };
    let l4_slice = &frame.eth_bytes[l4_off..];

    // 1 & 3. TCP TSO/GRO split and coalesced record unbundling
    if proto == 6 && l4_slice.len() >= 20 {
        let doff = (usize::from(l4_slice[12] >> 4) * 4).clamp(20, l4_slice.len());
        let tcp_hdr = &l4_slice[..doff];
        let tcp_pay = &l4_slice[doff..];
        let src_port = be_u16(l4_slice, 0);
        let dst_port = be_u16(l4_slice, 2);
        let base_seq = be_u32(l4_slice, 4);
        let flags = l4_slice[13];

        if tcp_pay.len() > MAX_TCP_TSO_SEG_BYTES {
            let chunks: Vec<&[u8]> = tcp_pay.chunks(MAX_TCP_TSO_SEG_BYTES).collect();
            let total = chunks.len();
            let mut out = Vec::with_capacity(total);
            let mut cur_seq = base_seq;
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let mut seg_l4 = Vec::with_capacity(doff + chunk.len());
                seg_l4.extend_from_slice(tcp_hdr);
                seg_l4[4..8].copy_from_slice(&cur_seq.to_be_bytes());
                let mut seg_flags = flags;
                if idx > 0 {
                    seg_flags &= !0x02; // SYN only on first segment
                }
                if idx + 1 < total {
                    seg_flags &= !0x09; // FIN/PSH only on final segment
                }
                seg_l4[13] = seg_flags;
                seg_l4.extend_from_slice(chunk);
                if let Some(rebuilt) = rebuild_ip_l4_frame(
                    &frame.eth_bytes,
                    IpL4FrameCtx {
                        l3_off,
                        et,
                        l4_off,
                        proto: 6,
                        sip,
                        dip,
                    },
                    &seg_l4,
                ) {
                    let mut f = frame.clone();
                    f.eth_bytes = rebuilt;
                    f.fcs = false;
                    f.bad_fcs = false;
                    out.push(f);
                }
                cur_seq = cur_seq.wrapping_add(chunk.len() as u32);
            }
            if !out.is_empty() {
                return out;
            }
        } else if let Some(records) = split_coalesced_tcp_records(src_port, dst_port, tcp_pay) {
            let mut out = Vec::with_capacity(records.len());
            let mut cur_seq = base_seq;
            for rec in records {
                let mut seg_l4 = Vec::with_capacity(doff + rec.len());
                seg_l4.extend_from_slice(tcp_hdr);
                seg_l4[4..8].copy_from_slice(&cur_seq.to_be_bytes());
                seg_l4.extend_from_slice(rec);
                if let Some(rebuilt) = rebuild_ip_l4_frame(
                    &frame.eth_bytes,
                    IpL4FrameCtx {
                        l3_off,
                        et,
                        l4_off,
                        proto: 6,
                        sip,
                        dip,
                    },
                    &seg_l4,
                ) {
                    let mut f = frame.clone();
                    f.eth_bytes = rebuilt;
                    f.fcs = false;
                    f.bad_fcs = false;
                    out.push(f);
                }
                cur_seq = cur_seq.wrapping_add(rec.len() as u32);
            }
            if out.len() >= 2 {
                return out;
            }
        }
    }

    // 2. Multi-chunk SCTP unbundling (2..=32 chunks summing exactly to SCTP body)
    if proto == 132 && l4_slice.len() >= 16 {
        let sctp_hdr = &l4_slice[..12];
        let body = &l4_slice[12..];
        let mut chunks = Vec::new();
        let mut pos = 0usize;
        let mut valid = true;
        while pos < body.len() {
            if chunks.len() >= MAX_UNBUNDLE_ITEMS || pos + 4 > body.len() {
                valid = false;
                break;
            }
            let clen = usize::from(be_u16(body, pos + 2));
            if clen < 4 {
                valid = false;
                break;
            }
            let padded = (clen + 3) & !3;
            if pos.saturating_add(padded) > body.len() {
                valid = false;
                break;
            }
            chunks.push(&body[pos..pos + padded]);
            pos += padded;
        }
        if valid && chunks.len() >= 2 && pos == body.len() {
            let mut out = Vec::with_capacity(chunks.len());
            for chunk in chunks {
                let mut seg_l4 = Vec::with_capacity(12 + chunk.len());
                seg_l4.extend_from_slice(sctp_hdr);
                seg_l4.extend_from_slice(chunk);
                if let Some(rebuilt) = rebuild_ip_l4_frame(
                    &frame.eth_bytes,
                    IpL4FrameCtx {
                        l3_off,
                        et,
                        l4_off,
                        proto: 132,
                        sip,
                        dip,
                    },
                    &seg_l4,
                ) {
                    let mut f = frame.clone();
                    f.eth_bytes = rebuilt;
                    f.fcs = false;
                    f.bad_fcs = false;
                    out.push(f);
                }
            }
            if out.len() >= 2 {
                return out;
            }
        }
    }

    alloc::vec![frame]
}

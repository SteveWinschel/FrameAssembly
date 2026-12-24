//! Layer 2 framing, VLAN/MPLS/EoMPLS peeling, and Layer 3/4 frame summarization.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use super::l7::{
    detect_stream_l7, detect_turn_or_stun, format_l7_detail_suffix, infer_universal_l7_label,
    is_dtls_record,
};
use super::ports::port_to_l7_name;

/// Formats a 6-byte Ethernet MAC address slice as lowercase colon-hex (`xx:xx:xx:xx:xx:xx`).
fn format_mac(bytes: &[u8]) -> String {
    let Some(&[b0, b1, b2, b3, b4, b5]) = bytes.first_chunk::<6>() else {
        return "00:00:00:00:00:00".to_string();
    };
    format!("{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}")
}

/// Peels stacked IEEE 802.1Q / 802.1ad VLAN tags, updating `offset`, `etype`, and `l2_tags`.
fn peel_vlan_tags(data: &[u8], offset: &mut usize, etype: &mut u16, l2_tags: &mut Vec<String>) {
    while matches!(*etype, 0x8100 | 0x88A8 | 0x9100) && *offset + 4 <= data.len() {
        let tci = u16::from_be_bytes([data[*offset], data[*offset + 1]]);
        let vid = tci & 0x0FFF;
        let pcp = (tci >> 13) & 0x07;
        if *etype == 0x88A8 || *etype == 0x9100 {
            l2_tags.push(format!("SVLAN={vid}"));
        } else if l2_tags.iter().any(|t: &String| t.starts_with("SVLAN=")) {
            l2_tags.push(format!("CVLAN={vid}"));
        } else if pcp > 0 {
            l2_tags.push(format!("VLAN={vid}(PCP={pcp})"));
        } else {
            l2_tags.push(format!("VLAN={vid}"));
        }
        *etype = u16::from_be_bytes([data[*offset + 2], data[*offset + 3]]);
        *offset += 4;
    }
}

/// Returns `true` when an EoMPLS control word wraps a recognized inner Ethernet payload.
fn is_supported_eompls_inner(dst_bytes: &[u8], inner_et: u16, inner_llc: &[u8]) -> bool {
    let known_et = matches!(
        inner_et,
        0x0800
            | 0x86DD
            | 0x0806
            | 0x8100
            | 0x88A8
            | 0x9100
            | 0x88CC
            | 0x8809
            | 0x888E
            | 0x88E5
            | 0x8808
            | 0x8863
            | 0x8864
            | 0x894F
            | 0x8892
            | 0x88B8
            | 0x88BA
            | 0x88A4
            | 0x8902
            | 0x892F
            | 0x88FB
            | 0x88E3
            | 0x88AB
            | 0x88CD
            | 0x88F7
            | 0xF1C1
            | 0x22F0
            | 0x8906
            | 0x8914
            | 0x0600
            | 0x0842
            | 0x0BAD
            | 0x2001
            | 0x22EA
            | 0x22F1
            | 0x22F3
            | 0x4305
            | 0x6003
            | 0x6004
            | 0x8038
            | 0x80E1
            | 0x80F3
            | 0x8137
            | 0x81FD
            | 0x886F
            | 0x8874
            | 0x887B
            | 0x8899
            | 0x889A
            | 0x88A2
            | 0x88AE
            | 0x88B7
            | 0x88CA
            | 0x88D8
            | 0x88D9
            | 0x88DC
            | 0x88E1
            | 0x88E7
            | 0x88EE
            | 0x88F5
            | 0x88F6
            | 0x88F8
            | 0x8903
            | 0x8909
            | 0x8917
            | 0x891D
            | 0x8926
            | 0x893A
            | 0x893F
            | 0x8940
            | 0x8947
            | 0x9000
            | 0x9021
            | 0x99FE
            | 0xAEFE
            | 0xCAFE
            | 0xFCFC
    );
    let inner_is_stp = dst_bytes == [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00] && inner_et <= 1500;
    let inner_is_llc = (3..=1500).contains(&inner_et)
        && (inner_llc.starts_with(&[0x42, 0x42, 0x03])
            || inner_llc.starts_with(&[0xAA, 0xAA, 0x03])
            || inner_llc.starts_with(&[0xFE, 0xFE, 0x03]));
    known_et || inner_is_stp || inner_is_llc
}

/// Maps an IS-IS PDU type number (`byte & 0x1F`) to a concise display name.
fn isis_pdu_name(pdu_type: u8) -> &'static str {
    match pdu_type {
        15 => "L1 LAN IIH",
        16 => "L2 LAN IIH",
        17 => "P2P IIH",
        18 => "L1 LSP",
        20 => "L2 LSP",
        24 => "L1 CSNP",
        25 => "L2 CSNP",
        26 => "L1 PSNP",
        27 => "L2 PSNP",
        _ => "PDU",
    }
}

/// Maps a PPPoE Discovery code byte to its stage acronym.
fn pppoe_code_name(code: u8) -> &'static str {
    match code {
        0x09 => "PADI",
        0x07 => "PADO",
        0x19 => "PADR",
        0x65 => "PADS",
        0xA7 => "PADT",
        _ => "Discovery",
    }
}

/// Summarizes a `LINUX_SLL2` (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) frame cleanly.
fn summarize_sll2_mctp(data: &[u8]) -> (String, String, String) {
    let mctp = &data[20..];
    if mctp.len() < 5 {
        return (
            "EID ? -> EID ?".to_string(),
            "MCTP".to_string(),
            format!("MCTP SLL2 ({} bytes)", mctp.len()),
        );
    }
    let dst_eid = mctp[1];
    let src_eid = mctp[2];
    let msg_type = mctp[4] & 0x7F;
    let body = &mctp[5..];
    let endpoints = format!("EID {src_eid} -> EID {dst_eid}");
    match msg_type {
        0x00 => {
            let cmd = body.get(1).copied().unwrap_or(0);
            (
                endpoints,
                "MCTPC".to_string(),
                format!("MCTP Control cmd=0x{cmd:02x}"),
            )
        }
        0x01 => {
            let pldm_type = body.get(1).copied().unwrap_or(0) & 0x3F;
            let cmd = body.get(2).copied().unwrap_or(0);
            (
                endpoints,
                "PLDM".to_string(),
                format!("PLDM type={pldm_type} cmd=0x{cmd:02x}"),
            )
        }
        0x04 => {
            let opcode = body.get(4).copied().unwrap_or(0);
            (
                endpoints,
                "NVME-MI".to_string(),
                format!("NVMe-MI opcode=0x{opcode:02x}"),
            )
        }
        0x05 => {
            let ver = body.first().copied().unwrap_or(0);
            let req = body.get(1).copied().unwrap_or(0);
            (
                endpoints,
                "SPDM".to_string(),
                format!("SPDM ver=0x{ver:02x} code=0x{req:02x}"),
            )
        }
        other => (
            endpoints,
            "MCTP".to_string(),
            format!("MCTP msgtype=0x{other:02x} ({} B)", body.len()),
        ),
    }
}

/// Dissects a single raw frame with explicit `linktype` (`LINKTYPE_ETHERNET = 1` or `LINKTYPE_LINUX_SLL2 = 276`).
pub fn summarize_frame_with_linktype(data: &[u8], linktype: u32) -> (String, String, String) {
    if linktype == crate::pcap::LINKTYPE_LINUX_SLL2
        && data.len() >= 20
        && u16::from_be_bytes([data[0], data[1]]) == 0x00FA
        && u16::from_be_bytes([data[8], data[9]]) == 290
    {
        return summarize_sll2_mctp(data);
    }
    summarize_frame(data)
}

/// Dissects a single raw Ethernet frame into `(endpoints, proto_label, summary_text)`.
///
/// Peels 802.1Q / 802.1ad VLAN tags, RFC 3032 multi-label MPLS stacks, RFC 4448 EoMPLS
/// control words when carrying Ethernet PDUs, IEEE 802.3 LLC/SNAP headers (CDP, IS-IS,
/// STP, RFC 1042 SNAP), L2 control/industrial EtherTypes (PPPoE, MACsec, PFC, NSH,
/// PROFINET, GOOSE, SV, EtherCAT), IPv4 headers (`IHL >= 20`), and IPv6 extension headers
/// (`0` Hop-by-Hop, `43` non-SRv6 Routing, `44` Fragment, `60` Destination Options).
pub fn summarize_frame(data: &[u8]) -> (String, String, String) {
    if data.len() < 14 {
        return (
            "unknown -> unknown".to_string(),
            "RAW".to_string(),
            format!("{} bytes", data.len()),
        );
    }

    let mut dst_mac = format_mac(&data[0..6]);
    let mut src_mac = format_mac(&data[6..12]);
    let mut etype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    let mut l2_tags = Vec::new();

    peel_vlan_tags(data, &mut offset, &mut etype, &mut l2_tags);

    if matches!(etype, 0x8847 | 0x8848) && offset + 4 <= data.len() {
        while let Some(&[b0, b1, b2, b3]) = data[offset..].first_chunk::<4>() {
            let entry = u32::from_be_bytes([b0, b1, b2, b3]);
            let label = entry >> 12;
            let bos = (entry >> 8) & 1;
            l2_tags.push(format!("MPLS={label}"));
            offset += 4;
            if bos == 1 {
                break;
            }
        }
        if let Some(&first_byte) = data.get(offset) {
            match first_byte >> 4 {
                4 if offset + 20 <= data.len() => etype = 0x0800,
                6 if offset + 40 <= data.len() => etype = 0x86DD,
                0 if offset + 18 <= data.len() && data[offset..offset + 4] == [0, 0, 0, 0] => {
                    let inner_et = u16::from_be_bytes([data[offset + 16], data[offset + 17]]);
                    let inner_llc = data.get(offset + 18..).unwrap_or(&[]);
                    if is_supported_eompls_inner(
                        &data[offset + 4..offset + 10],
                        inner_et,
                        inner_llc,
                    ) {
                        dst_mac = format_mac(&data[offset + 4..offset + 10]);
                        src_mac = format_mac(&data[offset + 10..offset + 16]);
                        etype = inner_et;
                        offset += 18;
                        peel_vlan_tags(data, &mut offset, &mut etype, &mut l2_tags);
                    }
                }
                _ => {}
            }
        }
    }

    let frame_data: &[u8] = if etype <= 1500 {
        let l2_end = offset.saturating_add(usize::from(etype)).min(data.len());
        let llc = &data[offset.min(l2_end)..l2_end];
        let tag_prefix = format_tag_prefix(&l2_tags);
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x01, 0x04]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "PAGP".to_string(),
                format!("{tag_prefix}Cisco Port Aggregation Protocol frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x01, 0x11]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "UDLD".to_string(),
                format!("{tag_prefix}Cisco Unidirectional Link Detection frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x03]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "VTP".to_string(),
                format!("{tag_prefix}Cisco VLAN Trunking Protocol frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x04]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "DTP".to_string(),
                format!("{tag_prefix}Cisco Dynamic Trunking Protocol frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00]) {
            let detail = if llc.len() >= 10 {
                format!(
                    "{tag_prefix}Cisco Discovery Protocol v{} (ttl={}s)",
                    llc[8], llc[9]
                )
            } else {
                format!("{tag_prefix}Cisco Discovery Protocol frame")
            };
            return (format!("{src_mac} -> {dst_mac}"), "CDP".to_string(), detail);
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x81, 0x01, 0xA2]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "SONMP".to_string(),
                format!("{tag_prefix}Nortel/Avaya SONMP frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0xE0, 0x2B, 0x00, 0xBB]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "EDP".to_string(),
                format!("{tag_prefix}Extreme Discovery Protocol frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0xE0, 0x52, 0x20, 0x00]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "FDP".to_string(),
                format!("{tag_prefix}Foundry/Brocade Discovery Protocol frame"),
            );
        }
        if llc.starts_with(&[0xAA, 0xAA, 0x03, 0x08, 0x00, 0x07, 0x80, 0x9B]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "DDP".to_string(),
                format!("{tag_prefix}AppleTalk DDP frame"),
            );
        }
        if llc.starts_with(&[0xFC, 0xFC, 0x03]) {
            return (
                format!("{src_mac} -> {dst_mac}"),
                "IBMRPL".to_string(),
                format!("{tag_prefix}IBM Remote Program Load frame"),
            );
        }
        if llc.starts_with(&[0xFE, 0xFE, 0x03]) {
            if llc.get(3) == Some(&0x81) {
                return (
                    format!("{src_mac} -> {dst_mac}"),
                    "CLNP".to_string(),
                    format!("{tag_prefix}ISO 8473 CLNP PDU"),
                );
            }
            if llc.get(3) == Some(&0x82) {
                return (
                    format!("{src_mac} -> {dst_mac}"),
                    "ESIS".to_string(),
                    format!("{tag_prefix}ISO 9542 ES-IS PDU"),
                );
            }
            let detail = if llc.get(3) == Some(&0x83) && llc.len() >= 8 {
                format!("{tag_prefix}IS-IS {}", isis_pdu_name(llc[7] & 0x1F))
            } else {
                format!("{tag_prefix}IS-IS PDU")
            };
            return (
                format!("{src_mac} -> {dst_mac}"),
                "ISIS".to_string(),
                detail,
            );
        }
        if llc.starts_with(&[0x42, 0x42, 0x03]) {
            if dst_mac == "01:80:c2:00:00:21" {
                return (
                    format!("{src_mac} -> {dst_mac}"),
                    "GVRP".to_string(),
                    format!("{tag_prefix}IEEE 802.1Q GVRP PDU"),
                );
            }
            if dst_mac == "01:80:c2:00:00:20" {
                return (
                    format!("{src_mac} -> {dst_mac}"),
                    "GMRP".to_string(),
                    format!("{tag_prefix}IEEE 802.1D GMRP PDU"),
                );
            }
            return (
                format!("{src_mac} -> {dst_mac}"),
                "STP".to_string(),
                format!("{tag_prefix}Spanning Tree Protocol BPDU"),
            );
        }
        if llc.len() >= 8 && llc.starts_with(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]) {
            etype = u16::from_be_bytes([llc[6], llc[7]]);
            offset += 8;
            let sliced = &data[..l2_end];
            peel_vlan_tags(sliced, &mut offset, &mut etype, &mut l2_tags);
            sliced
        } else {
            &data[..l2_end]
        }
    } else {
        data
    };

    match etype {
        0x0806 if offset + 28 <= frame_data.len() => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let arp = &frame_data[offset..offset + 28];
            let oper = u16::from_be_bytes([arp[6], arp[7]]);
            let spa = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
            let tpa = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
            let detail = if oper == 1 {
                format!("{tag_prefix}Who has {tpa}? Tell {spa}")
            } else {
                format!("{tag_prefix}{spa} is at {src_mac}")
            };
            (format!("{spa} -> {tpa}"), "ARP".to_string(), detail)
        }
        0x0800 if offset + 20 <= frame_data.len() => {
            let ip = &frame_data[offset..];
            let ihl = ((ip[0] & 0x0F) as usize) * 4;
            let proto = ip[9];
            let frag_field = u16::from_be_bytes([ip[6], ip[7]]);
            let frag_off = frag_field & 0x1FFF;
            let mf = (frag_field & 0x2000) != 0;
            let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            if ihl < 20 || ihl > ip.len() {
                let tag_prefix = format_tag_prefix(&l2_tags);
                return (
                    format!("{src_ip} -> {dst_ip}"),
                    "IPv4".to_string(),
                    format!("{tag_prefix}Malformed IPv4 header (IHL={ihl})"),
                );
            }
            if frag_off > 0 || mf {
                l2_tags.push(format!("FRAG(off={frag_off})"));
            }
            let tag_prefix = format_tag_prefix(&l2_tags);
            let l4_slice = &ip[ihl..];
            if frag_off > 0 {
                return (
                    format!("{src_ip} -> {dst_ip}"),
                    format!("IP({proto})"),
                    format!(
                        "{tag_prefix}IPv4 fragment offset={} ({} bytes)",
                        frag_off * 8,
                        l4_slice.len()
                    ),
                );
            }
            let (p_label, summary) = summarize_l4(proto, l4_slice, &tag_prefix);
            (format!("{src_ip} -> {dst_ip}"), p_label, summary)
        }
        0x86DD if offset + 40 <= frame_data.len() => {
            let ip6 = &frame_data[offset..];
            let mut next_hdr = ip6[6];
            let mut src_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&ip6[8..24]);
            let mut dst_bytes = [0u8; 16];
            dst_bytes.copy_from_slice(&ip6[24..40]);
            let src_ip = Ipv6Addr::from(src_bytes);
            let dst_ip = Ipv6Addr::from(dst_bytes);
            let mut l4_offset = 40usize;
            let mut frag_offset_units: Option<(u16, bool)> = None;

            for _ in 0..8 {
                match next_hdr {
                    0 | 43 | 60
                        if l4_offset + 8 <= ip6.len()
                            && (next_hdr != 43 || ip6.get(l4_offset + 2) != Some(&4)) =>
                    {
                        let ext_next = ip6[l4_offset];
                        let ext_len = (ip6[l4_offset + 1] as usize + 1) * 8;
                        if l4_offset + ext_len > ip6.len() {
                            break;
                        }
                        if next_hdr == 0 {
                            l2_tags.push("HBH".to_string());
                        }
                        next_hdr = ext_next;
                        l4_offset += ext_len;
                    }
                    44 if l4_offset + 8 <= ip6.len() => {
                        let ext_next = ip6[l4_offset];
                        let off_m = u16::from_be_bytes([ip6[l4_offset + 2], ip6[l4_offset + 3]]);
                        let off_units = (off_m >> 3) & 0x1FFF;
                        let mf = (off_m & 0x0001) != 0;
                        l2_tags.push(format!("FRAG(off={off_units})"));
                        frag_offset_units = Some((off_units, mf));
                        next_hdr = ext_next;
                        l4_offset += 8;
                    }
                    _ => break,
                }
            }

            let tag_prefix = format_tag_prefix(&l2_tags);
            let l4_slice = ip6.get(l4_offset..).unwrap_or(&[]);
            if let Some((off_units, _mf)) = frag_offset_units
                && off_units > 0
            {
                return (
                    format!("{src_ip} -> {dst_ip}"),
                    "IPv6-Frag".to_string(),
                    format!(
                        "{tag_prefix}IPv6 fragment offset={} next={next_hdr} ({} bytes)",
                        off_units * 8,
                        l4_slice.len()
                    ),
                );
            }
            let (p_label, summary) = summarize_l4(next_hdr, l4_slice, &tag_prefix);
            (format!("{src_ip} -> {dst_ip}"), p_label, summary)
        }
        0x88CC => (
            format!("{src_mac} -> {dst_mac}"),
            "LLDP".to_string(),
            format!(
                "{}Link Layer Discovery Protocol frame",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x8809 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            if frame_data.get(offset) == Some(&0x02) {
                (
                    format!("{src_mac} -> {dst_mac}"),
                    "LACPMARKER".to_string(),
                    format!("{tag_prefix}IEEE 802.3ad LACP Marker PDU"),
                )
            } else if frame_data.get(offset) == Some(&0x0A) {
                (
                    format!("{src_mac} -> {dst_mac}"),
                    "OSSP".to_string(),
                    format!("{tag_prefix}IEEE 802.3 OSSP Slow Protocol PDU"),
                )
            } else if frame_data.get(offset) == Some(&0x03) {
                (
                    format!("{src_mac} -> {dst_mac}"),
                    "EFMOAM".to_string(),
                    format!("{tag_prefix}IEEE 802.3ah EFM OAM Slow Protocols PDU"),
                )
            } else {
                (
                    format!("{src_mac} -> {dst_mac}"),
                    "LACP".to_string(),
                    format!("{tag_prefix}Link Aggregation Control Protocol PDU"),
                )
            }
        }
        0x888E => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            if frame_data.get(offset + 1) == Some(&5) {
                (
                    format!("{src_mac} -> {dst_mac}"),
                    "MKA".to_string(),
                    format!("{tag_prefix}IEEE 802.1X MACsec Key Agreement (EAPOL-MKA)"),
                )
            } else {
                (
                    format!("{src_mac} -> {dst_mac}"),
                    "EAPOL".to_string(),
                    format!("{tag_prefix}IEEE 802.1X EAP over LAN frame"),
                )
            }
        }
        0x88E5 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let ms = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if ms.len() >= 6 {
                let tci_an = ms[0];
                let pn = u32::from_be_bytes([ms[2], ms[3], ms[4], ms[5]]);
                format!("{tag_prefix}IEEE 802.1AE MACsec (tci_an=0x{tci_an:02x} pn={pn})")
            } else {
                format!("{tag_prefix}IEEE 802.1AE MACsec")
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                "MACSEC".to_string(),
                detail,
            )
        }
        0x8808 if frame_data.get(offset..offset + 2) == Some(&[0x00, 0x01]) => (
            format!("{src_mac} -> {dst_mac}"),
            "MACC".to_string(),
            format!(
                "{}IEEE 802.3 MAC Control PAUSE",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x8808 if frame_data.get(offset..offset + 2) == Some(&[0x01, 0x01]) => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let detail = if let Some(&[hi, lo]) = frame_data.get(offset + 2..offset + 4) {
                let enable = u16::from_be_bytes([hi, lo]);
                format!("{tag_prefix}IEEE 802.1Qbb PFC (enable=0x{enable:04x})")
            } else {
                format!("{tag_prefix}IEEE 802.1Qbb PFC")
            };
            (format!("{src_mac} -> {dst_mac}"), "PFC".to_string(), detail)
        }
        0x8863 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let pppoe = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if pppoe.len() >= 6 {
                let stage = pppoe_code_name(pppoe[1]);
                let sid = u16::from_be_bytes([pppoe[2], pppoe[3]]);
                format!("{tag_prefix}PPPoE {stage} (session=0x{sid:04x})")
            } else {
                format!("{tag_prefix}PPPoE Discovery")
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                "PPPOE".to_string(),
                detail,
            )
        }
        0x8864 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let pppoe = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if pppoe.len() >= 8 {
                let sid = u16::from_be_bytes([pppoe[2], pppoe[3]]);
                let ppp_proto = u16::from_be_bytes([pppoe[6], pppoe[7]]);
                format!("{tag_prefix}PPPoE Session (session=0x{sid:04x} proto=0x{ppp_proto:04x})")
            } else if pppoe.len() >= 6 {
                let sid = u16::from_be_bytes([pppoe[2], pppoe[3]]);
                format!("{tag_prefix}PPPoE Session (session=0x{sid:04x})")
            } else {
                format!("{tag_prefix}PPPoE Session")
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                "PPPOE".to_string(),
                detail,
            )
        }
        0x894F => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let nsh = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if nsh.len() >= 8 {
                let next_proto = nsh[3];
                let sph = u32::from_be_bytes([nsh[4], nsh[5], nsh[6], nsh[7]]);
                let spi = sph >> 8;
                let si = sph & 0xFF;
                format!("{tag_prefix}NSH (spi={spi} si={si} next=0x{next_proto:02x})")
            } else {
                format!("{tag_prefix}Network Service Header")
            };
            (format!("{src_mac} -> {dst_mac}"), "NSH".to_string(), detail)
        }
        0x8892 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let pn = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if pn.len() >= 2 {
                let frame_id = u16::from_be_bytes([pn[0], pn[1]]);
                let kind = if (0xFEFC..=0xFEFF).contains(&frame_id) {
                    "DCP"
                } else {
                    "Cyclic RT"
                };
                format!("{tag_prefix}PROFINET {kind} (frame_id=0x{frame_id:04x})")
            } else {
                format!("{tag_prefix}PROFINET Real-Time frame")
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                "PROFINET".to_string(),
                detail,
            )
        }
        0x88B8 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let g = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if g.len() >= 2 {
                let appid = u16::from_be_bytes([g[0], g[1]]);
                format!("{tag_prefix}IEC 61850 GOOSE (appid=0x{appid:04x})")
            } else {
                format!("{tag_prefix}IEC 61850 GOOSE")
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                "GOOSE".to_string(),
                detail,
            )
        }
        0x88BA => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let sv = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if sv.len() >= 2 {
                let appid = u16::from_be_bytes([sv[0], sv[1]]);
                format!("{tag_prefix}IEC 61850 SV (appid=0x{appid:04x})")
            } else {
                format!("{tag_prefix}IEC 61850 SV")
            };
            (format!("{src_mac} -> {dst_mac}"), "SV".to_string(), detail)
        }
        0x88A4 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let ec = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if ec.len() >= 3 {
                format!("{tag_prefix}EtherCAT frame (cmd={})", ec[2])
            } else {
                format!("{tag_prefix}EtherCAT frame")
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                "ETHERCAT".to_string(),
                detail,
            )
        }
        0x8902 => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let cfm = frame_data.get(offset..).unwrap_or(&[]);
            let detail = if cfm.len() >= 2 {
                format!(
                    "{tag_prefix}CFM OAM (mdlevel={}, opcode={})",
                    cfm[0] >> 5,
                    cfm[1]
                )
            } else {
                format!("{tag_prefix}CFM OAM frame")
            };
            (format!("{src_mac} -> {dst_mac}"), "CFM".to_string(), detail)
        }
        0x892F => (
            format!("{src_mac} -> {dst_mac}"),
            "HSR".to_string(),
            format!("{}IEC 62439-3 HSR tag", format_tag_prefix(&l2_tags)),
        ),
        0x88FB => (
            format!("{src_mac} -> {dst_mac}"),
            "PRP".to_string(),
            format!("{}IEC 62439-3 PRP Supervision", format_tag_prefix(&l2_tags)),
        ),
        0x88E3 => (
            format!("{src_mac} -> {dst_mac}"),
            "MRP".to_string(),
            format!("{}IEC 62439-2 MRP ring frame", format_tag_prefix(&l2_tags)),
        ),
        0x88AB => (
            format!("{src_mac} -> {dst_mac}"),
            "EPL".to_string(),
            format!("{}Ethernet POWERLINK frame", format_tag_prefix(&l2_tags)),
        ),
        0x88CD => (
            format!("{src_mac} -> {dst_mac}"),
            "SERCOSIII".to_string(),
            format!("{}Sercos III industrial frame", format_tag_prefix(&l2_tags)),
        ),
        0x88F7 => (
            format!("{src_mac} -> {dst_mac}"),
            "GPTP".to_string(),
            format!("{}IEEE 802.1AS gPTP message", format_tag_prefix(&l2_tags)),
        ),
        0xF1C1 => (
            format!("{src_mac} -> {dst_mac}"),
            "RTAG".to_string(),
            format!(
                "{}IEEE 802.1CB FRER R-TAG frame",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x22F0 => (
            format!("{src_mac} -> {dst_mac}"),
            "AVTP".to_string(),
            format!("{}IEEE 1722 AVTP stream frame", format_tag_prefix(&l2_tags)),
        ),
        0x8906 => (
            format!("{src_mac} -> {dst_mac}"),
            "FCOE".to_string(),
            format!("{}T11 FC-BB-5 FCoE frame", format_tag_prefix(&l2_tags)),
        ),
        0x8914 => (
            format!("{src_mac} -> {dst_mac}"),
            "FIP".to_string(),
            format!(
                "{}FCoE Initialization Protocol",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x0600 => (
            format!("{src_mac} -> {dst_mac}"),
            "XNSIDP".to_string(),
            format!("{}XNS IDP frame", format_tag_prefix(&l2_tags)),
        ),
        0x0842 => (
            format!("{src_mac} -> {dst_mac}"),
            "WOL".to_string(),
            format!("{}Wake-on-LAN Magic Packet", format_tag_prefix(&l2_tags)),
        ),
        0x0BAD => (
            format!("{src_mac} -> {dst_mac}"),
            "VINESIP".to_string(),
            format!("{}Banyan VINES IP frame", format_tag_prefix(&l2_tags)),
        ),
        0x2001 => (
            format!("{src_mac} -> {dst_mac}"),
            "CGMP".to_string(),
            format!(
                "{}Cisco Group Management Protocol",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x22EA => (
            format!("{src_mac} -> {dst_mac}"),
            "MRPMSRP".to_string(),
            format!("{}IEEE 802.1Qat MSRP frame", format_tag_prefix(&l2_tags)),
        ),
        0x22F1 => (
            format!("{src_mac} -> {dst_mac}"),
            "ROHC".to_string(),
            format!("{}ROHC over Ethernet", format_tag_prefix(&l2_tags)),
        ),
        0x22F3 => (
            format!("{src_mac} -> {dst_mac}"),
            "TRILL".to_string(),
            format!("{}IETF TRILL frame", format_tag_prefix(&l2_tags)),
        ),
        0x4305 => (
            format!("{src_mac} -> {dst_mac}"),
            "BATADV".to_string(),
            format!("{}B.A.T.M.A.N. Advanced frame", format_tag_prefix(&l2_tags)),
        ),
        0x6003 => (
            format!("{src_mac} -> {dst_mac}"),
            "DECDNA".to_string(),
            format!("{}DECnet Phase IV DNA frame", format_tag_prefix(&l2_tags)),
        ),
        0x6004 => (
            format!("{src_mac} -> {dst_mac}"),
            "DECLAT".to_string(),
            format!(
                "{}DEC Local Area Transport frame",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x8038 => (
            format!("{src_mac} -> {dst_mac}"),
            "DECSTP".to_string(),
            format!(
                "{}DEC Spanning Tree Protocol frame",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x80E1 => (
            format!("{src_mac} -> {dst_mac}"),
            "DLR".to_string(),
            format!("{}Device Level Ring frame", format_tag_prefix(&l2_tags)),
        ),
        0x80F3 => (
            format!("{src_mac} -> {dst_mac}"),
            "AARP".to_string(),
            format!("{}AppleTalk ARP frame", format_tag_prefix(&l2_tags)),
        ),
        0x8137 => (
            format!("{src_mac} -> {dst_mac}"),
            "IPX".to_string(),
            format!("{}Novell IPX frame", format_tag_prefix(&l2_tags)),
        ),
        0x81FD => (
            format!("{src_mac} -> {dst_mac}"),
            "ISMP".to_string(),
            format!("{}Enterasys ISMP frame", format_tag_prefix(&l2_tags)),
        ),
        0x886F => (
            format!("{src_mac} -> {dst_mac}"),
            "MSNLB".to_string(),
            format!("{}Microsoft NLB Heartbeat", format_tag_prefix(&l2_tags)),
        ),
        0x8874 => (
            format!("{src_mac} -> {dst_mac}"),
            "BRCMTAG".to_string(),
            format!("{}Broadcom Switch Tag", format_tag_prefix(&l2_tags)),
        ),
        0x887B => (
            format!("{src_mac} -> {dst_mac}"),
            "HOMEPLUG".to_string(),
            format!("{}HomePlug 1.0 MME frame", format_tag_prefix(&l2_tags)),
        ),
        0x8899 => {
            let label = if frame_data.get(offset) == Some(&0x03) {
                "RLDP"
            } else {
                "RRCP"
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                label.to_string(),
                format!("{}Realtek {label} frame", format_tag_prefix(&l2_tags)),
            )
        }
        0x889A => (
            format!("{src_mac} -> {dst_mac}"),
            "HYPERSCSI".to_string(),
            format!("{}HyperSCSI frame", format_tag_prefix(&l2_tags)),
        ),
        0x88A2 => (
            format!("{src_mac} -> {dst_mac}"),
            "AOE".to_string(),
            format!("{}ATA over Ethernet frame", format_tag_prefix(&l2_tags)),
        ),
        0x88AE => (
            format!("{src_mac} -> {dst_mac}"),
            "BRDWLK".to_string(),
            format!("{}Cisco Boardwalk frame", format_tag_prefix(&l2_tags)),
        ),
        0x88B7 => (
            format!("{src_mac} -> {dst_mac}"),
            "IEEE802A".to_string(),
            format!(
                "{}IEEE 802a OUI Extended frame",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x88CA => (
            format!("{src_mac} -> {dst_mac}"),
            "TIPC".to_string(),
            format!("{}TIPC Layer 2 frame", format_tag_prefix(&l2_tags)),
        ),
        0x88D8 => (
            format!("{src_mac} -> {dst_mac}"),
            "CESOETH".to_string(),
            format!("{}MEF 8 CESoETH frame", format_tag_prefix(&l2_tags)),
        ),
        0x88D9 => (
            format!("{src_mac} -> {dst_mac}"),
            "LLTD".to_string(),
            format!(
                "{}Link Layer Topology Discovery",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x88DC => (
            format!("{src_mac} -> {dst_mac}"),
            "WSMP".to_string(),
            format!("{}IEEE 1609.3 WSMP frame", format_tag_prefix(&l2_tags)),
        ),
        0x88E1 => (
            format!("{src_mac} -> {dst_mac}"),
            "HOMEPLUGAV".to_string(),
            format!("{}HomePlug AV MME frame", format_tag_prefix(&l2_tags)),
        ),
        0x809A => (
            format!("{src_mac} -> {dst_mac}"),
            "WPANETH".to_string(),
            format!("{}IEEE 802.15.4 over Ethernet", format_tag_prefix(&l2_tags)),
        ),
        0x88D1 => (
            format!("{src_mac} -> {dst_mac}"),
            "SLMP".to_string(),
            format!("{}Mitsubishi SLMP frame", format_tag_prefix(&l2_tags)),
        ),
        0xA0ED => (
            format!("{src_mac} -> {dst_mac}"),
            "SIXLOWPANETH".to_string(),
            format!("{}6LoWPAN over Ethernet", format_tag_prefix(&l2_tags)),
        ),
        0xC0DE => (
            format!("{src_mac} -> {dst_mac}"),
            "XIP".to_string(),
            format!(
                "{}eXpressive Internet Protocol",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0xC0DF => (
            format!("{src_mac} -> {dst_mac}"),
            "NWP".to_string(),
            format!("{}Neighborhood Watch Protocol", format_tag_prefix(&l2_tags)),
        ),
        0x88E7 => (
            format!("{src_mac} -> {dst_mac}"),
            "PBB".to_string(),
            format!(
                "{}IEEE 802.1ah PBB I-TAG frame",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x88EE => (
            format!("{src_mac} -> {dst_mac}"),
            "ELMI".to_string(),
            format!("{}MEF 16 E-LMI frame", format_tag_prefix(&l2_tags)),
        ),
        0x88F5 => (
            format!("{src_mac} -> {dst_mac}"),
            "MVRP".to_string(),
            format!("{}IEEE 802.1Q MVRP frame", format_tag_prefix(&l2_tags)),
        ),
        0x88F6 => (
            format!("{src_mac} -> {dst_mac}"),
            "MMRP".to_string(),
            format!("{}IEEE 802.1Q MMRP frame", format_tag_prefix(&l2_tags)),
        ),
        0x88F8 => (
            format!("{src_mac} -> {dst_mac}"),
            "NCSI".to_string(),
            format!("{}DMTF NC-SI frame", format_tag_prefix(&l2_tags)),
        ),
        0x8903 => (
            format!("{src_mac} -> {dst_mac}"),
            "CFP".to_string(),
            format!("{}Cisco FabricPath frame", format_tag_prefix(&l2_tags)),
        ),
        0x8909 => (
            format!("{src_mac} -> {dst_mac}"),
            "CISCOMETADATA".to_string(),
            format!("{}Cisco TrustSec MetaData", format_tag_prefix(&l2_tags)),
        ),
        0x8917 => (
            format!("{src_mac} -> {dst_mac}"),
            "MIH".to_string(),
            format!("{}IEEE 802.21 MIH frame", format_tag_prefix(&l2_tags)),
        ),
        0x891D => (
            format!("{src_mac} -> {dst_mac}"),
            "TTE".to_string(),
            format!("{}TTEthernet PCF frame", format_tag_prefix(&l2_tags)),
        ),
        0x8926 => (
            format!("{src_mac} -> {dst_mac}"),
            "VNTAG".to_string(),
            format!("{}Cisco VN-Tag frame", format_tag_prefix(&l2_tags)),
        ),
        0x893A => (
            format!("{src_mac} -> {dst_mac}"),
            "IEEE1905".to_string(),
            format!("{}IEEE 1905.1a frame", format_tag_prefix(&l2_tags)),
        ),
        0x893F => (
            format!("{src_mac} -> {dst_mac}"),
            "ETAG".to_string(),
            format!("{}IEEE 802.1BR E-TAG frame", format_tag_prefix(&l2_tags)),
        ),
        0x8940 => (
            format!("{src_mac} -> {dst_mac}"),
            "ECP".to_string(),
            format!("{}IEEE 802.1Qbg ECP frame", format_tag_prefix(&l2_tags)),
        ),
        0x8947 => (
            format!("{src_mac} -> {dst_mac}"),
            "GNW".to_string(),
            format!("{}ETSI GeoNetworking frame", format_tag_prefix(&l2_tags)),
        ),
        0x9000 => (
            format!("{src_mac} -> {dst_mac}"),
            "ECTP".to_string(),
            format!(
                "{}Ethernet Config Testing Protocol",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0x9021 => (
            format!("{src_mac} -> {dst_mac}"),
            "RTMAC".to_string(),
            format!("{}RTnet Real-Time MAC frame", format_tag_prefix(&l2_tags)),
        ),
        0x99FE => {
            let label = if frame_data.get(offset) == Some(&0x00) {
                "ASAMCMP"
            } else {
                "TECMP"
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                label.to_string(),
                format!(
                    "{}{label} capture module frame",
                    format_tag_prefix(&l2_tags)
                ),
            )
        }
        0xAEFE => (
            format!("{src_mac} -> {dst_mac}"),
            "ECPRI".to_string(),
            format!("{}eCPRI fronthaul frame", format_tag_prefix(&l2_tags)),
        ),
        0xCAFE => (
            format!("{src_mac} -> {dst_mac}"),
            "LLT".to_string(),
            format!(
                "{}Veritas Low Latency Transport",
                format_tag_prefix(&l2_tags)
            ),
        ),
        0xFCFC => (
            format!("{src_mac} -> {dst_mac}"),
            "MDSHDR".to_string(),
            format!("{}Cisco MDS Switch Header", format_tag_prefix(&l2_tags)),
        ),
        _ => {
            let tag_prefix = format_tag_prefix(&l2_tags);
            let proto = if dst_mac == "01:80:c2:00:00:00" {
                "STP"
            } else if l2_tags.iter().any(|t| t.starts_with("SVLAN=")) {
                "QINQ"
            } else if l2_tags.iter().any(|t| t.starts_with("VLAN=")) {
                "VLAN"
            } else if l2_tags.iter().any(|t| t.starts_with("MPLS=")) {
                "MPLS"
            } else {
                "L2"
            };
            (
                format!("{src_mac} -> {dst_mac}"),
                proto.to_string(),
                format!("{tag_prefix}EtherType 0x{etype:04x}"),
            )
        }
    }
}

/// Formats accumulated Layer 2/3 shim tags into a bracketed summary prefix.
fn format_tag_prefix(l2_tags: &[String]) -> String {
    if l2_tags.is_empty() {
        String::new()
    } else {
        format!("[{}] ", l2_tags.join(" "))
    }
}

/// Maps an RFC 9260 SCTP chunk type identifier to its concise uppercase name.
fn sctp_chunk_name(chunk_type: u8) -> &'static str {
    match chunk_type {
        0 => "DATA",
        1 => "INIT",
        2 => "INIT-ACK",
        3 => "SACK",
        4 => "HEARTBEAT",
        5 => "HEARTBEAT-ACK",
        6 => "ABORT",
        7 => "SHUTDOWN",
        8 => "SHUTDOWN-ACK",
        9 => "ERROR",
        10 => "COOKIE-ECHO",
        11 => "COOKIE-ACK",
        14 => "SHUTDOWN-COMPLETE",
        _ => "CHUNK",
    }
}

/// Maps an RFC 2205 / RFC 4640 RSVP message type code to its human-readable name.
fn rsvp_msg_name(msg_type: u8) -> &'static str {
    match msg_type {
        1 => "Path",
        2 => "Resv",
        3 => "PathErr",
        4 => "ResvErr",
        5 => "PathTear",
        6 => "ResvTear",
        7 => "ResvConf",
        20 => "Hello",
        _ => "Message",
    }
}

/// Dissects the Layer 4 or Layer 3 control header carried inside an IPv4 or IPv6 packet.
pub fn summarize_l4(proto: u8, l4: &[u8], tag_prefix: &str) -> (String, String) {
    match proto {
        6 if l4.len() >= 20 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let hdr_len = (((l4[12] >> 4) as usize) * 4).max(20);
            let flags = l4[13];
            let payload_len = l4.len().saturating_sub(hdr_len);
            let payload = l4.get(hdr_len..).unwrap_or(&[]);

            let mut flag_names = Vec::new();
            for (bit, name) in [
                (0x02, "SYN"),
                (0x10, "ACK"),
                (0x08, "PSH"),
                (0x04, "RST"),
                (0x01, "FIN"),
                (0x20, "URG"),
                (0x40, "ECE"),
                (0x80, "CWR"),
            ] {
                if flags & bit != 0 {
                    flag_names.push(name);
                }
            }
            let flags_str = if flag_names.is_empty() {
                "NONE".to_string()
            } else {
                flag_names.join(" ")
            };

            let l7_proto = if payload_len > 0 {
                detect_stream_l7(sport, dport, payload)
                    .or_else(|| port_to_l7_name(dport, true))
                    .or_else(|| port_to_l7_name(sport, true))
            } else {
                None
            };
            let label = l7_proto.unwrap_or("TCP").to_string();
            let ack_part = if flags & 0x10 != 0 {
                format!(" ack={ack}")
            } else {
                String::new()
            };
            let detail_suffix = format_l7_detail_suffix(&label, payload, true);
            (
                label,
                format!(
                    "{tag_prefix}{sport} -> {dport} [{flags_str}] seq={seq}{ack_part} len={payload_len}{detail_suffix}"
                ),
            )
        }
        17 if l4.len() >= 8 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let payload_len = l4.len().saturating_sub(8);
            let payload = &l4[8..];
            let disambiguated = if is_dtls_record(payload) {
                Some("DTLS")
            } else if (sport == 3478 || dport == 3478) && !payload.is_empty() {
                detect_turn_or_stun(payload)
            } else if !payload.is_empty() {
                detect_stream_l7(sport, dport, payload)
            } else {
                None
            };
            let l7_proto = disambiguated
                .or_else(|| port_to_l7_name(dport, false))
                .or_else(|| port_to_l7_name(sport, false));
            let label = l7_proto.unwrap_or("UDP").to_string();
            let detail_suffix = format_l7_detail_suffix(&label, payload, false);
            (
                label,
                format!("{tag_prefix}{sport} -> {dport} len={payload_len}{detail_suffix}"),
            )
        }
        1 if l4.len() >= 4 => {
            let icmp_type = l4[0];
            let icmp_code = l4[1];
            let desc = match icmp_type {
                8 => "Echo Request",
                0 => "Echo Reply",
                3 => "Destination Unreachable",
                5 => "Redirect",
                11 => "Time Exceeded",
                _ => "Control Message",
            };
            (
                "ICMP".to_string(),
                format!("{tag_prefix}{desc} (type={icmp_type} code={icmp_code})"),
            )
        }
        58 if l4.len() >= 4 => {
            let icmp6_type = l4[0];
            let (label, desc) = match icmp6_type {
                128 => ("ICMPv6", "Echo Request"),
                129 => ("ICMPv6", "Echo Reply"),
                130..=132 | 143 => ("MLD", "Multicast Listener Discovery"),
                133..=137 => ("NDP", "Neighbor Discovery Protocol"),
                _ => ("ICMPv6", "Control Message"),
            };
            (
                label.to_string(),
                format!("{tag_prefix}{desc} (type={icmp6_type})"),
            )
        }
        2 => match l4.first().copied() {
            Some(0x13) => (
                "DVMRP".to_string(),
                format!("{tag_prefix}Distance Vector Multicast Routing Protocol"),
            ),
            Some(0xFC..=0xFF) => (
                "RGMP".to_string(),
                format!("{tag_prefix}Router-port Group Management Protocol"),
            ),
            _ => (
                "IGMP".to_string(),
                format!("{tag_prefix}Multicast Membership Message"),
            ),
        },
        9 => (
            "IGRP".to_string(),
            format!("{tag_prefix}Cisco IGRP Routing Packet"),
        ),
        36 => (
            "XTP".to_string(),
            format!("{tag_prefix}Xpress Transport Protocol"),
        ),
        48 => (
            "DSR".to_string(),
            format!("{tag_prefix}Dynamic Source Routing"),
        ),
        83 => (
            "VINESFRP".to_string(),
            format!("{tag_prefix}Banyan VINES FRP"),
        ),
        93 => (
            "AX25".to_string(),
            format!("{tag_prefix}Amateur Radio AX.25 over IP"),
        ),
        97 => (
            "ETHERIP".to_string(),
            format!("{tag_prefix}EtherIP Encapsulation"),
        ),
        108 => (
            "IPCOMP".to_string(),
            format!("{tag_prefix}IP Payload Compression"),
        ),
        113 => (
            "PGM".to_string(),
            format!("{tag_prefix}Pragmatic General Multicast"),
        ),
        135 => (
            "MIPV6".to_string(),
            format!("{tag_prefix}Mobile IPv6 Mobility Header"),
        ),
        137 => (
            "MPLSINIP".to_string(),
            format!("{tag_prefix}MPLS-in-IP Encapsulation"),
        ),
        139 => (
            "HIP".to_string(),
            format!("{tag_prefix}Host Identity Protocol v2"),
        ),
        140 => (
            "SHIM6".to_string(),
            format!("{tag_prefix}Shim6 Multihoming Header"),
        ),
        143 => (
            "ETHOVERIP".to_string(),
            format!("{tag_prefix}Ethernet-over-IP (RFC 8986)"),
        ),
        4 => {
            let detail = if l4.len() >= 20 && (l4[0] >> 4) == 4 {
                let src = Ipv4Addr::new(l4[12], l4[13], l4[14], l4[15]);
                let dst = Ipv4Addr::new(l4[16], l4[17], l4[18], l4[19]);
                format!("{tag_prefix}IPv4-in-IP ({src} -> {dst})")
            } else {
                format!("{tag_prefix}IPv4-in-IP Encapsulation ({} bytes)", l4.len())
            };
            ("IPIP".to_string(), detail)
        }
        41 => {
            let detail = if l4.len() >= 40 && (l4[0] >> 4) == 6 {
                let mut src_bytes = [0u8; 16];
                src_bytes.copy_from_slice(&l4[8..24]);
                let mut dst_bytes = [0u8; 16];
                dst_bytes.copy_from_slice(&l4[24..40]);
                let src = Ipv6Addr::from(src_bytes);
                let dst = Ipv6Addr::from(dst_bytes);
                format!("{tag_prefix}IPv6-in-IP ({src} -> {dst})")
            } else {
                format!("{tag_prefix}IPv6-in-IP Encapsulation ({} bytes)", l4.len())
            };
            ("IPIP".to_string(), detail)
        }
        43 if l4.len() >= 8 && l4[2] == 4 => (
            "SRV6".to_string(),
            format!(
                "{tag_prefix}SRv6 Routing Header (sl={} le={})",
                l4[3], l4[4]
            ),
        ),
        46 => {
            let detail = if l4.len() >= 8 && (l4[0] >> 4) == 1 {
                let msg_type = l4[1];
                format!(
                    "{tag_prefix}RSVP {} (type={msg_type})",
                    rsvp_msg_name(msg_type)
                )
            } else {
                format!("{tag_prefix}RSVP ({} bytes)", l4.len())
            };
            ("RSVP".to_string(), detail)
        }
        47 => {
            if l4.len() >= 4 {
                let flags = u16::from_be_bytes([l4[0], l4[1]]);
                let gre_proto = u16::from_be_bytes([l4[2], l4[3]]);
                if gre_proto == 0x22EB || (gre_proto == 0x88BE && (flags & 0x1000) != 0) {
                    return (
                        "ERSPAN".to_string(),
                        format!("{tag_prefix}ERSPAN Encapsulated Frame (proto=0x{gre_proto:04x})"),
                    );
                }
                if gre_proto == 0x2001 {
                    return (
                        "NHRP".to_string(),
                        format!("{tag_prefix}NHRP over DMVPN GRE (proto=0x2001)"),
                    );
                }
            }
            ("GRE".to_string(), format!("{tag_prefix}GRE Tunnel Packet"))
        }
        54 => (
            "NHRP".to_string(),
            format!("{tag_prefix}Next Hop Resolution Protocol"),
        ),
        88 => (
            "EIGRP".to_string(),
            format!("{tag_prefix}Enhanced Interior Gateway Routing Protocol"),
        ),
        50 => (
            "ESP".to_string(),
            format!("{tag_prefix}IPsec Encapsulating Security Payload"),
        ),
        51 => (
            "AH".to_string(),
            format!("{tag_prefix}IPsec Authentication Header"),
        ),
        89 => (
            "OSPF".to_string(),
            format!("{tag_prefix}Open Shortest Path First"),
        ),
        103 => (
            "PIM".to_string(),
            format!("{tag_prefix}Protocol Independent Multicast"),
        ),
        112 => (
            "VRRP".to_string(),
            format!("{tag_prefix}Virtual Router Redundancy Protocol"),
        ),
        115 => {
            let detail = if l4.len() >= 4 {
                let sid = u32::from_be_bytes([l4[0], l4[1], l4[2], l4[3]]);
                let kind = if sid == 0 { "Control" } else { "Session" };
                format!("{tag_prefix}L2TPv3 {kind} (sid=0x{sid:08x})")
            } else {
                format!("{tag_prefix}L2TPv3 Packet ({} bytes)", l4.len())
            };
            ("L2TP".to_string(), detail)
        }
        132 if l4.len() >= 12 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            if l4.len() >= 16 {
                let chunk_type = l4[12];
                let raw_chunk_len = usize::from(u16::from_be_bytes([l4[14], l4[15]]));
                let chunk_end = 12usize.saturating_add(raw_chunk_len.max(4)).min(l4.len());
                if chunk_type == 0 && chunk_end >= 28 && l4.len() >= 28 {
                    let ppid = u32::from_be_bytes([l4[24], l4[25], l4[26], l4[27]]);
                    let data_payload = &l4[28..chunk_end];
                    let ppid_proto = match ppid {
                        1 => Some("IUA"),
                        2 => Some("M2UA"),
                        3 => Some("M3UA"),
                        4 => Some("SUA"),
                        5 => Some("M2PA"),
                        6 => Some("V5UA"),
                        8 => Some("BICC"),
                        10 => Some("DUA"),
                        13 => Some("Q931"),
                        18 => Some("S1AP"),
                        19 => Some("RUA"),
                        20 => Some("HNBAP"),
                        24 => Some("SBCAP"),
                        25 => Some("NBAP"),
                        27 => Some("X2AP"),
                        29 => Some("LCSAP"),
                        43 => Some("M2AP"),
                        44 => Some("M3AP"),
                        46 => Some("DIAMETER"),
                        50 => Some("RTCDC"),
                        60 => Some("NGAP"),
                        61 => Some("XNAP"),
                        62 => Some("F1AP"),
                        64 => Some("E1AP"),
                        70 => Some("E2AP"),
                        73 => Some("W1AP"),
                        _ => None,
                    };
                    let port_proto = if sport == 38412 || dport == 38412 {
                        Some("NGAP")
                    } else if sport == 36412 || dport == 36412 {
                        Some("S1AP")
                    } else if sport == 3868 || dport == 3868 {
                        Some("DIAMETER")
                    } else if sport == 2905 || dport == 2905 {
                        Some("M3UA")
                    } else if sport == 38422 || dport == 38422 {
                        Some("XNAP")
                    } else if sport == 38472 || dport == 38472 {
                        Some("F1AP")
                    } else if sport == 38462 || dport == 38462 {
                        Some("E1AP")
                    } else if sport == 36422 || dport == 36422 {
                        Some("X2AP")
                    } else if sport == 29118 || dport == 29118 {
                        Some("SGSAP")
                    } else if sport == 3565 || dport == 3565 {
                        Some("M2PA")
                    } else if sport == 2904 || dport == 2904 {
                        Some("M2UA")
                    } else if sport == 14001 || dport == 14001 {
                        Some("SUA")
                    } else if sport == 9900 || dport == 9900 {
                        Some("IUA")
                    } else if sport == 5675 || dport == 5675 {
                        Some("V5UA")
                    } else if sport == 29168 || dport == 29168 {
                        Some("SBCAP")
                    } else if sport == 36443 || dport == 36443 {
                        Some("M2AP")
                    } else if sport == 36444 || dport == 36444 {
                        Some("M3AP")
                    } else if sport == 9082 || dport == 9082 {
                        Some("LCSAP")
                    } else if sport == 37464 || dport == 37464 {
                        Some("E2AP")
                    } else {
                        None
                    };
                    let l7_proto = ppid_proto
                        .or(port_proto)
                        .or_else(|| infer_universal_l7_label(sport, dport, data_payload));
                    let label = l7_proto.unwrap_or("SCTP").to_string();
                    let detail_suffix = format_l7_detail_suffix(&label, data_payload, false);
                    return (
                        label,
                        format!(
                            "{tag_prefix}{sport} -> {dport} (ppid={ppid} len={}){detail_suffix}",
                            data_payload.len()
                        ),
                    );
                }
                let chunk_name = sctp_chunk_name(chunk_type);
                return (
                    "SCTP".to_string(),
                    format!("{tag_prefix}{sport} -> {dport} {chunk_name}"),
                );
            }
            (
                "SCTP".to_string(),
                format!("{tag_prefix}{sport} -> {dport}"),
            )
        }
        33 if l4.len() >= 16 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let doff_words = l4[4];
            let ccval = l4[5] >> 4;
            let cscov = l4[5] & 0x0F;
            let pkt_type = (l4[8] >> 1) & 0x0F;
            let x_bit = l4[8] & 0x01;
            let type_name = crate::ast::DccpType::from_code(pkt_type)
                .map_or("Unknown", crate::ast::DccpType::keyword);
            if x_bit == 1
                && pkt_type == 2
                && doff_words == 4
                && ccval == 0
                && cscov == 0
                && l4.len() > 16
            {
                let data_payload = &l4[16..];
                let label = infer_universal_l7_label(sport, dport, data_payload)
                    .unwrap_or("DCCP")
                    .to_string();
                let detail_suffix = format_l7_detail_suffix(&label, data_payload, false);
                return (
                    label,
                    format!(
                        "{tag_prefix}{sport} -> {dport} DCCP-Data (len={}){detail_suffix}",
                        data_payload.len()
                    ),
                );
            }
            (
                "DCCP".to_string(),
                format!(
                    "{tag_prefix}{sport} -> {dport} {type_name} (hdr={})",
                    usize::from(doff_words) * 4
                ),
            )
        }
        136 if l4.len() >= 8 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let cscov = u16::from_be_bytes([l4[4], l4[5]]);
            let data_payload = &l4[8..];
            let label = if cscov == 0 && !data_payload.is_empty() {
                infer_universal_l7_label(sport, dport, data_payload).unwrap_or("UDPLITE")
            } else {
                "UDPLITE"
            };
            let detail_suffix = format_l7_detail_suffix(label, data_payload, false);
            (
                label.to_string(),
                format!(
                    "{tag_prefix}{sport} -> {dport} Cov={cscov} (len={}){detail_suffix}",
                    data_payload.len()
                ),
            )
        }
        other => (
            format!("IP({other})"),
            format!("{tag_prefix}Protocol {other} ({} bytes)", l4.len()),
        ),
    }
}

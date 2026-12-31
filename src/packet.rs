//! Low-level network packet construction, header framing, and wire serialization utilities.
//!
//! This module provides deterministic wire-format builders for Layer 2 (Ethernet II, IEEE 802.3
//! LLC, IEEE 802.1Q VLAN, IEEE 802.1ad QinQ, IEEE 802.3 CRC-32 FCS trailers, RFC 4448 EoMPLS
//! pseudowire framing, and RFC 3032 multi-label MPLS shim stacks), Layer 3 (RFC 791 IPv4 with
//! Router Alert and RFC 8200 IPv6 with Hop-by-Hop and Fragment extension headers), and Layer 4
//! (RFC 9293/7323 TCP with compact options, SACK blocks, MD5, TFO, and RFC 768 UDP datagrams),
//! including RFC 1071 checksums and negative-test corruption toggles.

use alloc::string::ToString;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::{
    L2Modifiers, L3Modifiers, L4Modifiers, MplsSpec, TcpFlag, TcpOptions, TransportProto,
};
use crate::error::CompilerError;

/// Precomputed reflected IEEE 802.3 CRC-32 lookup table (polynomial `0xEDB88320`).
const IEEE8023_CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut byte_idx = 0;
    while byte_idx < 256 {
        let mut crc = byte_idx as u32;
        let mut bit_idx = 0;
        while bit_idx < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit_idx += 1;
        }
        table[byte_idx] = crc;
        byte_idx += 1;
    }
    table
};

/// Computes the reflected IEEE 802.3 CRC-32 Frame Check Sequence across multiple contiguous slices.
///
/// Uses the precomputed 256-entry table for polynomial `0xEDB88320` (`init = 0xFFFFFFFF`,
/// `xorout = 0xFFFFFFFF`) with zero heap allocations.
pub(crate) fn ieee8023_crc32_slices(slices: &[&[u8]]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for slice in slices {
        for &byte in *slice {
            let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
            crc = (crc >> 8) ^ IEEE8023_CRC32_TABLE[idx];
        }
    }
    !crc
}

/// Computes the reflected IEEE 802.3 CRC-32 Frame Check Sequence over `data`.
///
/// Uses the standard IEEE 802.3 polynomial (`0xEDB88320`), `init = 0xFFFFFFFF`, and
/// `xorout = 0xFFFFFFFF`; callers serialize the resulting value in little-endian wire order.
pub fn ieee8023_crc32(data: &[u8]) -> u32 {
    ieee8023_crc32_slices(&[data])
}

/// Accumulates big-endian 16-bit words from `slice` into a `u64` one's-complement sum,
/// preserving cross-slice odd-byte alignment via `carry`.
#[inline]
fn internet_checksum_accumulate(sum: &mut u64, carry: &mut Option<u8>, mut slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    if let Some(hi) = carry.take() {
        *sum += u64::from(u16::from_be_bytes([hi, slice[0]]));
        slice = &slice[1..];
    }
    let (blocks, tail) = slice.as_chunks::<32>();
    if !blocks.is_empty() {
        let mut lanes = [0u64; 4];
        for block in blocks {
            let (words, _) = block.as_chunks::<2>();
            lanes[0] += u64::from(u16::from_be_bytes(words[0]))
                + u64::from(u16::from_be_bytes(words[4]))
                + u64::from(u16::from_be_bytes(words[8]))
                + u64::from(u16::from_be_bytes(words[12]));
            lanes[1] += u64::from(u16::from_be_bytes(words[1]))
                + u64::from(u16::from_be_bytes(words[5]))
                + u64::from(u16::from_be_bytes(words[9]))
                + u64::from(u16::from_be_bytes(words[13]));
            lanes[2] += u64::from(u16::from_be_bytes(words[2]))
                + u64::from(u16::from_be_bytes(words[6]))
                + u64::from(u16::from_be_bytes(words[10]))
                + u64::from(u16::from_be_bytes(words[14]));
            lanes[3] += u64::from(u16::from_be_bytes(words[3]))
                + u64::from(u16::from_be_bytes(words[7]))
                + u64::from(u16::from_be_bytes(words[11]))
                + u64::from(u16::from_be_bytes(words[15]));
        }
        *sum += lanes[0] + lanes[1] + lanes[2] + lanes[3];
    }
    let (pairs, rem) = tail.as_chunks::<2>();
    for pair in pairs {
        *sum += u64::from(u16::from_be_bytes(*pair));
    }
    if let Some(&last) = rem.first() {
        *carry = Some(last);
    }
}

/// Folds a 64-bit RFC 1071 accumulator (plus any trailing odd byte) into the 16-bit one's complement.
#[inline]
fn finalize_internet_checksum(mut sum: u64, carry: Option<u8>) -> u16 {
    if let Some(hi) = carry {
        sum += u64::from(hi) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the 16-bit one's complement Internet Checksum (RFC 1071) over multiple byte slices.
///
/// Correctly carries odd-length bytes across slice boundaries and accumulates in `u64` to avoid
/// 32-bit overflow on large buffers while enabling LLVM auto-vectorization over 32-byte blocks.
///
/// # Examples
/// ```
/// use frameassembly::packet::internet_checksum;
///
/// let data = [0x45, 0x00, 0x00, 0x3c];
/// let csum = internet_checksum(&[&data]);
/// assert_ne!(csum, 0);
/// ```
pub fn internet_checksum(data: &[&[u8]]) -> u16 {
    let mut sum: u64 = 0;
    let mut carry: Option<u8> = None;
    for slice in data {
        internet_checksum_accumulate(&mut sum, &mut carry, slice);
    }
    finalize_internet_checksum(sum, carry)
}

/// Computes the RFC 1071 one's complement pseudo-header + payload Layer 4 checksum for IPv4 or IPv6.
///
/// Used by DCCP (`33`) and UDP-Lite (`136`), where `pseudo_len` is the total transport packet length
/// and `covered_slices` selects either the full packet or the partial checksum coverage prefix.
#[must_use]
pub fn l4_pseudo_checksum(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    pseudo_len: usize,
    covered_slices: &[&[u8]],
) -> u16 {
    let mut sum: u64 = 0;
    let mut carry: Option<u8> = None;
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let src_octets = src.octets();
            let dst_octets = dst.octets();
            let len_u16 = (pseudo_len as u16).to_be_bytes();
            let pseudo = [
                src_octets[0],
                src_octets[1],
                src_octets[2],
                src_octets[3],
                dst_octets[0],
                dst_octets[1],
                dst_octets[2],
                dst_octets[3],
                0,
                proto,
                len_u16[0],
                len_u16[1],
            ];
            internet_checksum_accumulate(&mut sum, &mut carry, &pseudo);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&src.octets());
            pseudo[16..32].copy_from_slice(&dst.octets());
            pseudo[32..36].copy_from_slice(&(pseudo_len as u32).to_be_bytes());
            pseudo[39] = proto;
            internet_checksum_accumulate(&mut sum, &mut carry, &pseudo);
        }
        _ => return 0,
    }
    for slice in covered_slices {
        internet_checksum_accumulate(&mut sum, &mut carry, slice);
    }
    finalize_internet_checksum(sum, carry)
}

/// Encodes a 20-byte (or 24-byte with Router Alert) IPv4 header directly onto a fixed stack array.
fn encode_ipv4_header_stack(
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
    l3: &L3Modifiers,
    l4_and_payload_len: usize,
) -> Result<([u8; 24], usize), CompilerError> {
    let hdr_len: usize = if l3.router_alert { 24 } else { 20 };
    let total_len_usize = hdr_len
        .checked_add(l4_and_payload_len)
        .filter(|&n| n <= u16::MAX as usize)
        .ok_or_else(|| {
            CompilerError::BackendError(alloc::format!(
                "IPv4 total packet length ({} bytes) exceeds the 65,535-byte RFC 791 maximum",
                hdr_len.saturating_add(l4_and_payload_len)
            ))
        })?;
    let total_len = total_len_usize as u16;
    let dscp = l3.dscp.unwrap_or(0) & 0x3F;
    let ecn = l3.ecn.unwrap_or(0) & 0x03;
    let tos = (dscp << 2) | ecn;
    let ipid = l3.ipid.unwrap_or(0) as u16;
    let mut flags_and_offset: u16 = l3.frag_offset.unwrap_or(0) & 0x1FFF;
    if l3.df {
        flags_and_offset |= 0x4000;
    }
    if l3.mf {
        flags_and_offset |= 0x2000;
    }
    let ttl = l3.ttl.unwrap_or(64);

    let mut header = [0u8; 24];
    header[0] = if l3.router_alert { 0x46 } else { 0x45 };
    header[1] = tos;
    header[2..4].copy_from_slice(&total_len.to_be_bytes());
    header[4..6].copy_from_slice(&ipid.to_be_bytes());
    header[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
    header[8] = ttl;
    header[9] = protocol;
    header[12..16].copy_from_slice(&src);
    header[16..20].copy_from_slice(&dst);
    if l3.router_alert {
        header[20..24].copy_from_slice(&[0x94, 0x04, 0x00, 0x00]);
    }

    let mut checksum = internet_checksum(&[&header[..hdr_len]]);
    if l3.bad_ip_checksum {
        checksum ^= 0xFFFF;
    }
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    Ok((header, hdr_len))
}

/// Constructs a 20-byte (or 24-byte with Router Alert) IPv4 header with RFC 791 fields and checksum.
pub fn build_ipv4_header(
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
    l3: &L3Modifiers,
    l4_and_payload_len: usize,
) -> Result<Vec<u8>, CompilerError> {
    let (buf, len) = encode_ipv4_header_stack(src, dst, protocol, l3, l4_and_payload_len)?;
    Ok(buf[..len].to_vec())
}

/// Encodes a 40-byte IPv6 header (plus optional 8-byte Hop-by-Hop and 8-byte Fragment extension
/// headers) directly onto a fixed stack array.
fn encode_ipv6_header_stack(
    src: [u8; 16],
    dst: [u8; 16],
    next_header: u8,
    l3: &L3Modifiers,
    l4_and_payload_len: usize,
) -> Result<([u8; 56], usize), CompilerError> {
    let has_hbh = l3.router_alert;
    let has_frag = l3.ipid.is_some() || l3.mf || l3.frag_offset.is_some();
    let ext_len = usize::from(has_hbh) * 8 + usize::from(has_frag) * 8;
    let after_hbh_nh = if has_frag { 44_u8 } else { next_header };
    let outer_nh = if has_hbh { 0_u8 } else { after_hbh_nh };

    let total_v6_payload = ext_len
        .checked_add(l4_and_payload_len)
        .filter(|&n| n <= u16::MAX as usize)
        .ok_or_else(|| {
            CompilerError::BackendError(alloc::format!(
                "IPv6 payload length ({} bytes) exceeds the 65,535-byte RFC 8200 header limit",
                ext_len.saturating_add(l4_and_payload_len)
            ))
        })?;
    let payload_len = total_v6_payload as u16;
    let dscp = l3.dscp.unwrap_or(0) & 0x3F;
    let ecn = l3.ecn.unwrap_or(0) & 0x03;
    let tc = (dscp << 2) | ecn;
    let flow_label = l3.flowlabel.unwrap_or(0) & 0x000F_FFFF;
    let v_tc_fl: u32 = (0x6_u32 << 28) | ((tc as u32) << 20) | flow_label;
    let hop_limit = l3.ttl.unwrap_or(64);

    let mut header = [0u8; 56];
    header[0..4].copy_from_slice(&v_tc_fl.to_be_bytes());
    header[4..6].copy_from_slice(&payload_len.to_be_bytes());
    header[6] = outer_nh;
    header[7] = hop_limit;
    header[8..24].copy_from_slice(&src);
    header[24..40].copy_from_slice(&dst);

    let mut pos = 40usize;
    if has_hbh {
        header[pos..pos + 8].copy_from_slice(&[
            after_hbh_nh,
            0x00,
            0x05,
            0x02,
            0x00,
            0x00,
            0x01,
            0x00,
        ]);
        pos += 8;
    }
    if has_frag {
        let frag_off = l3.frag_offset.unwrap_or(0) & 0x1FFF;
        let mf_bit = u16::from(l3.mf);
        let off_m = (frag_off << 3) | mf_bit;
        let frag_id = l3.ipid.unwrap_or(0);
        header[pos] = next_header;
        header[pos + 1] = 0x00;
        header[pos + 2..pos + 4].copy_from_slice(&off_m.to_be_bytes());
        header[pos + 4..pos + 8].copy_from_slice(&frag_id.to_be_bytes());
        pos += 8;
    }
    Ok((header, pos))
}

/// Constructs a 40-byte IPv6 header per RFC 8200 with optional Hop-by-Hop Router Alert (`0`)
/// and Fragment (`44`) extension headers.
pub fn build_ipv6_header(
    src: [u8; 16],
    dst: [u8; 16],
    next_header: u8,
    l3: &L3Modifiers,
    l4_and_payload_len: usize,
) -> Result<Vec<u8>, CompilerError> {
    let (buf, len) = encode_ipv6_header_stack(src, dst, next_header, l3, l4_and_payload_len)?;
    Ok(buf[..len].to_vec())
}

/// Encodes TCP options into a 4-byte-aligned 40-byte stack buffer capped at the RFC 9293 limit.
fn encode_tcp_options_stack(opts: &TcpOptions) -> Result<([u8; 40], usize), CompilerError> {
    let mut options_buf = [0u8; 40];
    let mut len = 0usize;
    let push_byte =
        |buffer: &mut [u8; 40], len: &mut usize, byte: u8| -> Result<(), CompilerError> {
            if *len >= 40 {
                return Err(CompilerError::BackendError(
                    "TCP options exceed the 40-byte RFC 9293 header options limit".to_string(),
                ));
            }
            buffer[*len] = byte;
            *len += 1;
            Ok(())
        };
    let push_slice =
        |buffer: &mut [u8; 40], len: &mut usize, bytes: &[u8]| -> Result<(), CompilerError> {
            if len.saturating_add(bytes.len()) > 40 {
                return Err(CompilerError::BackendError(
                    "TCP options exceed the 40-byte RFC 9293 header options limit".to_string(),
                ));
            }
            buffer[*len..*len + bytes.len()].copy_from_slice(bytes);
            *len += bytes.len();
            Ok(())
        };

    if let Some(mss) = opts.mss {
        push_byte(&mut options_buf, &mut len, 2)?;
        push_byte(&mut options_buf, &mut len, 4)?;
        push_slice(&mut options_buf, &mut len, &mss.to_be_bytes())?;
    }
    let has_ts = opts.tsval.is_some() || opts.tsecr.is_some();
    if opts.sack_perm && has_ts {
        // Compact Linux-style 20-byte SYN option packing: MSS(4) + SACKPerm(2) + TS(10) + NOP+WS(4)
        push_slice(&mut options_buf, &mut len, &[4, 2, 8, 10])?;
        push_slice(
            &mut options_buf,
            &mut len,
            &opts.tsval.unwrap_or(0).to_be_bytes(),
        )?;
        push_slice(
            &mut options_buf,
            &mut len,
            &opts.tsecr.unwrap_or(0).to_be_bytes(),
        )?;
    } else {
        if opts.sack_perm {
            push_slice(&mut options_buf, &mut len, &[4, 2])?;
        }
        if has_ts {
            while len % 4 != 2 {
                push_byte(&mut options_buf, &mut len, 1)?;
            }
            push_slice(&mut options_buf, &mut len, &[8, 10])?;
            push_slice(
                &mut options_buf,
                &mut len,
                &opts.tsval.unwrap_or(0).to_be_bytes(),
            )?;
            push_slice(
                &mut options_buf,
                &mut len,
                &opts.tsecr.unwrap_or(0).to_be_bytes(),
            )?;
        }
    }
    if let Some(wscale) = opts.wscale {
        if len % 4 != 1 {
            push_byte(&mut options_buf, &mut len, 1)?;
        }
        push_slice(&mut options_buf, &mut len, &[3, 3, wscale])?;
    }
    if !opts.sack_blocks.is_empty() {
        let opt_len = 2usize.saturating_add(opts.sack_blocks.len().saturating_mul(8));
        if len.saturating_add(opt_len) > 40 {
            return Err(CompilerError::BackendError(
                "TCP options exceed the 40-byte RFC 9293 header options limit".to_string(),
            ));
        }
        push_byte(&mut options_buf, &mut len, 5)?;
        push_byte(&mut options_buf, &mut len, opt_len as u8)?;
        for &(left, right) in &opts.sack_blocks {
            push_slice(&mut options_buf, &mut len, &left.to_be_bytes())?;
            push_slice(&mut options_buf, &mut len, &right.to_be_bytes())?;
        }
    }
    if let Some(md5) = &opts.tcp_md5 {
        push_tcp_tlv_option_stack(&mut options_buf, &mut len, 19, md5)?;
    }
    if let Some(tfo) = &opts.tfo {
        push_tcp_tlv_option_stack(&mut options_buf, &mut len, 34, tfo)?;
    }
    if let Some(tcp_ao) = &opts.tcp_ao {
        const DEFAULT_TCP_AO: [u8; 14] = [
            1, 1, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        ];
        let payload = if tcp_ao.is_empty() {
            &DEFAULT_TCP_AO[..]
        } else {
            tcp_ao.as_slice()
        };
        push_tcp_tlv_option_stack(&mut options_buf, &mut len, 29, payload)?;
    }
    if let Some(mptcp) = &opts.mptcp {
        const DEFAULT_MPTCP: [u8; 10] = [0x10, 0x81, 0, 0, 0, 0, 0, 0, 0, 1];
        let payload = if mptcp.is_empty() {
            &DEFAULT_MPTCP[..]
        } else {
            mptcp.as_slice()
        };
        push_tcp_tlv_option_stack(&mut options_buf, &mut len, 30, payload)?;
    }
    while !len.is_multiple_of(4) {
        push_byte(&mut options_buf, &mut len, 1)?;
    }
    Ok((options_buf, len))
}

/// Appends a TLV-encoded TCP option (`kind`, `2 + bytes.len()`, `bytes`) into a 40-byte stack buffer.
fn push_tcp_tlv_option_stack(
    buf: &mut [u8; 40],
    len: &mut usize,
    kind: u8,
    bytes: &[u8],
) -> Result<(), CompilerError> {
    let opt_len = 2usize.saturating_add(bytes.len());
    if len.saturating_add(opt_len) > 40 || opt_len > usize::from(u8::MAX) {
        return Err(CompilerError::BackendError(
            "TCP options exceed the 40-byte RFC 9293 header options limit".to_string(),
        ));
    }
    buf[*len] = kind;
    buf[*len + 1] = opt_len as u8;
    buf[*len + 2..*len + 2 + bytes.len()].copy_from_slice(bytes);
    *len += opt_len;
    Ok(())
}

/// Encodes TCP options into a 4-byte-aligned byte vector capped at the 40-byte RFC 9293 limit.
#[cfg(test)]
fn encode_tcp_options(opts: &TcpOptions) -> Result<Vec<u8>, CompilerError> {
    let (buf, len) = encode_tcp_options_stack(opts)?;
    Ok(buf[..len].to_vec())
}

/// Encodes a complete TCP header (20..=60 bytes) with checksum onto a fixed 60-byte stack array.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors TCP header wire fields directly to avoid wrapper struct allocation"
)]
fn encode_tcp_header_stack(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    flags: &[TcpFlag],
    seq: Option<u32>,
    ack_num: Option<u32>,
    win: Option<u16>,
    urgent: Option<u16>,
    tcp_options: Option<&TcpOptions>,
    payload: &[u8],
    bad_checksum: bool,
) -> Result<([u8; 60], usize), CompilerError> {
    let (opts_buf, opts_len) = match tcp_options {
        Some(opts) => encode_tcp_options_stack(opts)?,
        None => ([0u8; 40], 0usize),
    };
    let tcp_header_len = 20 + opts_len;
    let tcp_len_usize = tcp_header_len
        .checked_add(payload.len())
        .filter(|&n| n <= u16::MAX as usize)
        .ok_or_else(|| {
            CompilerError::BackendError(alloc::format!(
                "TCP segment length ({} bytes) exceeds the 65,535-byte packet limit",
                tcp_header_len.saturating_add(payload.len())
            ))
        })?;
    let tcp_len = tcp_len_usize as u32;
    let data_offset = (tcp_header_len / 4) as u8;

    let mut tcp_header = [0u8; 60];
    tcp_header[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp_header[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp_header[4..8].copy_from_slice(&seq.unwrap_or(0).to_be_bytes());
    tcp_header[8..12].copy_from_slice(&ack_num.unwrap_or(0).to_be_bytes());
    tcp_header[12] = data_offset << 4;

    let mut flag_byte = 0u8;
    for f in flags {
        match f {
            TcpFlag::Fin => flag_byte |= 0x01,
            TcpFlag::Syn => flag_byte |= 0x02,
            TcpFlag::Rst => flag_byte |= 0x04,
            TcpFlag::Psh => flag_byte |= 0x08,
            TcpFlag::Ack => flag_byte |= 0x10,
            TcpFlag::Urg => flag_byte |= 0x20,
            TcpFlag::Ece => flag_byte |= 0x40,
            TcpFlag::Cwr => flag_byte |= 0x80,
        }
    }
    tcp_header[13] = flag_byte;
    tcp_header[14..16].copy_from_slice(&win.unwrap_or(64240).to_be_bytes());
    tcp_header[18..20].copy_from_slice(&urgent.unwrap_or(0).to_be_bytes());
    if opts_len > 0 {
        tcp_header[20..20 + opts_len].copy_from_slice(&opts_buf[..opts_len]);
    }

    let hdr_slice = &tcp_header[..tcp_header_len];
    let mut checksum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let so = s.octets();
            let do_ = d.octets();
            let pseudo = [
                so[0],
                so[1],
                so[2],
                so[3],
                do_[0],
                do_[1],
                do_[2],
                do_[3],
                0,
                6,
                (tcp_len >> 8) as u8,
                tcp_len as u8,
            ];
            internet_checksum(&[&pseudo, hdr_slice, payload])
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s.octets());
            pseudo[16..32].copy_from_slice(&d.octets());
            pseudo[32..36].copy_from_slice(&tcp_len.to_be_bytes());
            pseudo[39] = 6;
            internet_checksum(&[&pseudo, hdr_slice, payload])
        }
        _ => {
            return Err(CompilerError::BackendError(
                "Source and Destination IP versions must match".to_string(),
            ));
        }
    };
    if bad_checksum {
        checksum ^= 0x0001;
    }
    tcp_header[16..18].copy_from_slice(&checksum.to_be_bytes());
    Ok((tcp_header, tcp_header_len))
}

/// Constructs a complete TCP segment including options, flags, and pseudo-header checksum.
#[allow(
    clippy::too_many_arguments,
    reason = "public wire-builder API mirroring TCP header fields"
)]
pub fn build_tcp_segment(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    flags: &[TcpFlag],
    seq: Option<u32>,
    ack_num: Option<u32>,
    win: Option<u16>,
    urgent: Option<u16>,
    tcp_options: Option<&TcpOptions>,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    build_tcp_segment_with_opts(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
        seq,
        ack_num,
        win,
        urgent,
        tcp_options,
        payload,
        false,
    )
}

/// Constructs a complete TCP segment with optional negative-testing checksum corruption.
#[allow(
    clippy::too_many_arguments,
    reason = "public wire-builder API mirroring TCP header fields plus checksum corruption toggle"
)]
pub fn build_tcp_segment_with_opts(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    flags: &[TcpFlag],
    seq: Option<u32>,
    ack_num: Option<u32>,
    win: Option<u16>,
    urgent: Option<u16>,
    tcp_options: Option<&TcpOptions>,
    payload: &[u8],
    bad_checksum: bool,
) -> Result<Vec<u8>, CompilerError> {
    let (hdr, hdr_len) = encode_tcp_header_stack(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
        seq,
        ack_num,
        win,
        urgent,
        tcp_options,
        payload,
        bad_checksum,
    )?;
    let mut segment = Vec::with_capacity(hdr_len + payload.len());
    segment.extend_from_slice(&hdr[..hdr_len]);
    segment.extend_from_slice(payload);
    Ok(segment)
}

/// Encodes an 8-byte RFC 768 UDP header (including mandatory RFC 8200 IPv6 zero-sum folding)
/// directly onto a fixed stack array.
fn encode_udp_header_stack(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    l4: &L4Modifiers,
) -> Result<[u8; 8], CompilerError> {
    let udp_len_usize = 8usize
        .checked_add(payload.len())
        .filter(|&n| n <= u16::MAX as usize)
        .ok_or_else(|| {
            CompilerError::BackendError(alloc::format!(
                "UDP datagram length ({} bytes) exceeds the 65,535-byte RFC 768 header limit",
                8usize.saturating_add(payload.len())
            ))
        })?;
    let udp_len = udp_len_usize as u16;
    let mut udp_header = [0u8; 8];
    udp_header[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp_header[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp_header[4..6].copy_from_slice(&udp_len.to_be_bytes());

    let udp_len_u32 = udp_len as u32;
    let checksum = if l4.no_checksum {
        match (src_ip, dst_ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => 0_u16,
            _ => {
                return Err(CompilerError::BackendError(
                    "Source and Destination IP versions must match".to_string(),
                ));
            }
        }
    } else {
        let computed = match (src_ip, dst_ip) {
            (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
                let src_octets = src_v4.octets();
                let dst_octets = dst_v4.octets();
                let pseudo = [
                    src_octets[0],
                    src_octets[1],
                    src_octets[2],
                    src_octets[3],
                    dst_octets[0],
                    dst_octets[1],
                    dst_octets[2],
                    dst_octets[3],
                    0,
                    17,
                    (udp_len >> 8) as u8,
                    udp_len as u8,
                ];
                let checksum_val = internet_checksum(&[&pseudo, &udp_header, payload]);
                if checksum_val == 0 {
                    0xFFFF
                } else {
                    checksum_val
                }
            }
            (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
                let mut pseudo = [0u8; 40];
                pseudo[0..16].copy_from_slice(&src_v6.octets());
                pseudo[16..32].copy_from_slice(&dst_v6.octets());
                pseudo[32..36].copy_from_slice(&udp_len_u32.to_be_bytes());
                pseudo[39] = 17;
                let checksum_val = internet_checksum(&[&pseudo, &udp_header, payload]);
                if checksum_val == 0 {
                    0xFFFF
                } else {
                    checksum_val
                }
            }
            _ => {
                return Err(CompilerError::BackendError(
                    "Source and Destination IP versions must match".to_string(),
                ));
            }
        };
        if l4.bad_checksum {
            let flipped = computed ^ 0x0001;
            if flipped == 0 {
                computed ^ 0x0002
            } else {
                flipped
            }
        } else {
            computed
        }
    };

    udp_header[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(udp_header)
}

/// Constructs a UDP datagram including mandatory IPv6 checksum handling per RFC 8200 §8.1.
pub fn build_udp_datagram(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    build_udp_datagram_with_opts(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload,
        &L4Modifiers::default(),
    )
}

/// Constructs a UDP datagram honoring `no_checksum` (`0x0000`) and `bad_checksum` negative toggles.
pub fn build_udp_datagram_with_opts(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    l4: &L4Modifiers,
) -> Result<Vec<u8>, CompilerError> {
    let hdr = encode_udp_header_stack(src_ip, dst_ip, src_port, dst_port, payload, l4)?;
    let mut datagram = Vec::with_capacity(8 + payload.len());
    datagram.extend_from_slice(&hdr);
    datagram.extend_from_slice(payload);
    Ok(datagram)
}

/// Constructs a complete IPv4 or IPv6 packet wrapping the given payload.
///
/// # Errors
/// Returns `CompilerError::BackendError` if IP versions do not match.
pub fn build_ip_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    l3: &L3Modifiers,
    payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let (hdr, hdr_len) =
                encode_ipv4_header_stack(s.octets(), d.octets(), protocol, l3, payload.len())?;
            let mut packet = Vec::with_capacity(hdr_len + payload.len());
            packet.extend_from_slice(&hdr[..hdr_len]);
            packet.extend_from_slice(payload);
            Ok(packet)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let (hdr, hdr_len) =
                encode_ipv6_header_stack(s.octets(), d.octets(), protocol, l3, payload.len())?;
            let mut packet = Vec::with_capacity(hdr_len + payload.len());
            packet.extend_from_slice(&hdr[..hdr_len]);
            packet.extend_from_slice(payload);
            Ok(packet)
        }
        _ => Err(CompilerError::BackendError(
            "Source and Destination IP versions must match".to_string(),
        )),
    }
}

/// Returns the exact Layer 2 payload length enforced against `config.max_mtu`.
///
/// For Ethernet II frames, subtracts the 14-byte base header, any outer VLAN (`4` B) or QinQ
/// (`8` B) tag, and any trailing CRC-32 FCS (`4` B), leaving MPLS `4*N` label shims inside the
/// payload. For `LINUX_SLL2` frames, exempts the 20-byte pseudo-header. Also returns the
/// effective MTU ceiling (capping IEEE 802.3 LLC length-framed packets at `min(max_mtu, 1500)`).
pub(crate) fn measure_l2_payload_for_mtu(
    frame: &[u8],
    l2: &L2Modifiers,
    protocol_is_vlan: bool,
    protocol_is_qinq: bool,
    linktype: u32,
    configured_max_mtu: u32,
) -> (usize, u32) {
    if linktype == crate::pcap::LINKTYPE_LINUX_SLL2 {
        return (frame.len().saturating_sub(20), configured_max_mtu);
    }
    let outer_tag_len = if l2.qinq.is_some() || protocol_is_qinq {
        8usize
    } else if l2.vlan.is_some() || protocol_is_vlan {
        4usize
    } else {
        0usize
    };
    let fcs_len = if l2.fcs || l2.bad_fcs { 4usize } else { 0usize };
    let header_len = 14usize.saturating_add(outer_tag_len);
    let payload_len = frame
        .len()
        .saturating_sub(header_len.saturating_add(fcs_len));
    let et_offset = 12usize.saturating_add(outer_tag_len);
    let is_ieee8023_llc = frame.len() >= et_offset.saturating_add(2)
        && u16::from_be_bytes([frame[et_offset], frame[et_offset + 1]]) <= 1500;
    let effective_max = if is_ieee8023_llc {
        configured_max_mtu.min(1500)
    } else {
        configured_max_mtu
    };
    (payload_len, effective_max)
}

/// Returns the exact Layer 2 header byte length (Ethernet II + optional QinQ/VLAN + MPLS/EoMPLS).
fn l2_prefix_len(l2: &L2Modifiers, ip_ethertype: u16) -> usize {
    let mpls_labels: &[MplsSpec] = if !l2.mpls_stack.is_empty() {
        &l2.mpls_stack
    } else {
        l2.mpls.as_slice()
    };
    let tag_len = if l2.qinq.is_some() {
        8
    } else if l2.vlan.is_some() {
        4
    } else {
        0
    };
    let mpls_len = mpls_labels.len() * 4;
    let eompls_len =
        if !mpls_labels.is_empty() && !matches!(ip_ethertype, 0x0800 | 0x86DD | 0x8847 | 0x8848) {
            18
        } else {
            0
        };
    14 + tag_len + mpls_len + eompls_len
}

/// Writes the Ethernet II, optional QinQ/VLAN, and optional MPLS/EoMPLS header prefix into `frame`.
fn write_l2_prefix(
    frame: &mut Vec<u8>,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    l2: &L2Modifiers,
    ip_ethertype: u16,
) {
    let mpls_labels: &[MplsSpec] = if !l2.mpls_stack.is_empty() {
        &l2.mpls_stack
    } else {
        l2.mpls.as_slice()
    };
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);

    if let Some(qinq) = &l2.qinq {
        frame.extend_from_slice(&crate::builders::l2::qinq::encode_qinq_tags(
            qinq,
            l2.vlan.as_ref(),
        ));
    } else if let Some(vlan) = &l2.vlan {
        frame.extend_from_slice(&0x8100_u16.to_be_bytes());
        let pcp = vlan.pcp.unwrap_or(0) & 0x07;
        let dei = vlan.dei.unwrap_or(0) & 0x01;
        let tci: u16 = ((pcp as u16) << 13) | ((dei as u16) << 12) | (vlan.vid & 0x0FFF);
        frame.extend_from_slice(&tci.to_be_bytes());
    }

    if !mpls_labels.is_empty() {
        let mpls_et = l2
            .ethertype
            .unwrap_or(if matches!(ip_ethertype, 0x8847 | 0x8848) {
                ip_ethertype
            } else {
                0x8847
            });
        frame.extend_from_slice(&mpls_et.to_be_bytes());
        for (idx, mpls) in mpls_labels.iter().enumerate() {
            let is_last = idx + 1 == mpls_labels.len();
            let exp = mpls.exp.unwrap_or(0) & 0x07;
            let bos = mpls.bos.unwrap_or(u8::from(is_last)) & 0x01;
            let ttl = mpls.ttl.unwrap_or(64);
            let mpls_entry: u32 = ((mpls.label & 0x000F_FFFF) << 12)
                | ((exp as u32) << 9)
                | ((bos as u32) << 8)
                | (ttl as u32);
            frame.extend_from_slice(&mpls_entry.to_be_bytes());
        }
        // RFC 4448 EoMPLS Ethernet encapsulation when carrying pure-L2 protocols over MPLS
        if !matches!(ip_ethertype, 0x0800 | 0x86DD | 0x8847 | 0x8848) {
            frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // PWE3 Control Word
            frame.extend_from_slice(&dst_mac);
            frame.extend_from_slice(&src_mac);
            frame.extend_from_slice(&ip_ethertype.to_be_bytes());
        }
    } else {
        let next_et = l2.ethertype.unwrap_or(ip_ethertype);
        frame.extend_from_slice(&next_et.to_be_bytes());
    }
}

/// Appends the optional 4-byte IEEE 802.3 CRC-32 FCS (or inverted `badfcs`) trailer to `frame`.
#[inline]
fn append_optional_fcs(frame: &mut Vec<u8>, l2: &L2Modifiers) {
    if l2.fcs || l2.bad_fcs {
        let crc = ieee8023_crc32(frame);
        let wire_crc = if l2.bad_fcs { crc ^ 0xFFFF_FFFF } else { crc };
        frame.extend_from_slice(&wire_crc.to_le_bytes());
    }
}

/// Prepends Ethernet, 802.1Q, 802.1ad QinQ, RFC 3032 multi-label MPLS (with RFC 4448 EoMPLS for
/// pure-L2 payloads), and optional IEEE 802.3 CRC-32 FCS trailers around an inner packet.
///
/// Note: Minimum 60-byte Ethernet runt padding is intentionally NOT appended implicitly so exact
/// unpadded wire-length expectations in unit and reverse-roundtrip suites remain deterministic.
pub fn build_ethernet_and_l2(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    l2: &L2Modifiers,
    ip_ethertype: u16,
    inner_packet: &[u8],
) -> Vec<u8> {
    let fcs_len = if l2.fcs || l2.bad_fcs { 4 } else { 0 };
    let mut frame =
        Vec::with_capacity(l2_prefix_len(l2, ip_ethertype) + inner_packet.len() + fcs_len);
    write_l2_prefix(&mut frame, src_mac, dst_mac, l2, ip_ethertype);
    frame.extend_from_slice(inner_packet);
    append_optional_fcs(&mut frame, l2);
    frame
}

/// Builds an IEEE 802.3 Ethernet frame wrapping a 3-byte LLC header (`dsap`, `ssap`, `ctrl`)
/// and `llc_payload`, returning `Err` if the total LLC length exceeds the 1,500-byte IEEE 802.3 ceiling.
pub fn build_ieee8023_llc_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    l2: &L2Modifiers,
    dsap: u8,
    ssap: u8,
    ctrl: u8,
    llc_payload: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let llc_len = 3usize.saturating_add(llc_payload.len());
    if llc_len > 1500 {
        return Err(CompilerError::BackendError(alloc::format!(
            "IEEE 802.3 LLC length ({llc_len} bytes) exceeds the 1,500-byte IEEE 802.3 frame limit"
        )));
    }
    let length_field = llc_len as u16;
    let fcs_len = if l2.fcs || l2.bad_fcs { 4 } else { 0 };
    let mut frame = Vec::with_capacity(l2_prefix_len(l2, length_field) + llc_len + fcs_len);
    write_l2_prefix(&mut frame, src_mac, dst_mac, l2, length_field);
    frame.push(dsap);
    frame.push(ssap);
    frame.push(ctrl);
    frame.extend_from_slice(llc_payload);
    append_optional_fcs(&mut frame, l2);
    Ok(frame)
}

/// Builds a complete wire-level packet supporting dual-stack IPv4/IPv6, L2, L3, and L4 modifiers.
///
/// Assembles Ethernet/VLAN/QinQ/MPLS, IPv4/IPv6, TCP/UDP, payload, and optional FCS directly
/// into a single pre-sized output buffer to eliminate intermediate per-layer allocations.
///
/// # Examples
/// ```
/// use std::net::Ipv4Addr;
/// use frameassembly::ast::{L2Modifiers, L3Modifiers, L4Modifiers};
/// use frameassembly::packet::build_wire_packet;
///
/// let src_ip = Ipv4Addr::new(10, 0, 0, 1).into();
/// let dst_ip = Ipv4Addr::new(10, 0, 0, 2).into();
/// let mac = [0; 6];
///
/// let packet = build_wire_packet(
///     src_ip, dst_ip, mac, mac,
///     &L2Modifiers::default(), &L3Modifiers::default(), &L4Modifiers::default(),
///     true, 12345, 80, &[frameassembly::ast::TcpFlag::Syn],
///     None, None, None, None, Some(b"Hello"),
/// ).unwrap();
/// assert!(!packet.is_empty());
/// ```
///
/// # Errors
/// Returns `CompilerError::BackendError` if IP version matching fails or limits are exceeded.
#[allow(
    clippy::too_many_arguments,
    reason = "public wire-packet assembly API accepting explicit L2/L3/L4 header structs"
)]
pub fn build_wire_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    l2: &L2Modifiers,
    l3: &L3Modifiers,
    l4: &L4Modifiers,
    is_tcp: bool,
    src_port: u16,
    dst_port: u16,
    flags: &[TcpFlag],
    seq: Option<u32>,
    ack_num: Option<u32>,
    win: Option<u16>,
    urgent: Option<u16>,
    payload: Option<&[u8]>,
) -> Result<Vec<u8>, CompilerError> {
    let payload_bytes = payload.unwrap_or(&[]);

    let l4_proto_num = match l4.transport {
        Some(TransportProto::Dccp) => crate::builders::l4::DCCP_IP_PROTO,
        Some(TransportProto::Udplite) => crate::builders::l4::UDPLITE_IP_PROTO,
        _ if is_tcp => 6_u8,
        _ => 17_u8,
    };

    let fcs_len = if l2.fcs || l2.bad_fcs { 4 } else { 0 };

    // Fast single-allocation path for non-initial fragments, TCP, and UDP.
    if l3.frag_offset.unwrap_or(0) > 0 {
        let (ip_buf, ip_len, ip_ethertype) =
            encode_ip_header_dual_stack(src_ip, dst_ip, l4_proto_num, l3, payload_bytes.len())?;
        let mut frame = Vec::with_capacity(
            l2_prefix_len(l2, ip_ethertype) + ip_len + payload_bytes.len() + fcs_len,
        );
        write_l2_prefix(&mut frame, src_mac, dst_mac, l2, ip_ethertype);
        frame.extend_from_slice(&ip_buf[..ip_len]);
        frame.extend_from_slice(payload_bytes);
        append_optional_fcs(&mut frame, l2);
        return Ok(frame);
    }

    match l4.transport {
        Some(TransportProto::Dccp) => {
            let eff_seq = l4
                .dccp_seq48
                .or_else(|| seq.map(u64::from))
                .unwrap_or(crate::builders::l4::DEFAULT_DCCP_SEQ);
            let eff_ack = l4.dccp_ack48.or_else(|| ack_num.map(u64::from));
            let l4_segment = crate::builders::l4::build_dccp_l7_packet_with_opts(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                eff_seq,
                eff_ack,
                l4.ccval.unwrap_or(0),
                l4.cscov.unwrap_or(0),
                l4.bad_checksum,
                payload_bytes,
            )?;
            assemble_single_frame_with_l4_slice(
                src_ip,
                dst_ip,
                src_mac,
                dst_mac,
                l2,
                l3,
                l4_proto_num,
                &l4_segment,
                fcs_len,
            )
        }
        Some(TransportProto::Udplite) => {
            let l4_segment = crate::builders::l4::build_udplite_payload(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                l4.coverage.unwrap_or(0),
                l4.bad_checksum,
                payload_bytes,
            )?;
            assemble_single_frame_with_l4_slice(
                src_ip,
                dst_ip,
                src_mac,
                dst_mac,
                l2,
                l3,
                l4_proto_num,
                &l4_segment,
                fcs_len,
            )
        }
        _ if is_tcp => {
            let (tcp_hdr, tcp_hdr_len) = encode_tcp_header_stack(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                flags,
                seq,
                ack_num,
                win,
                urgent,
                l4.tcp_options.as_ref(),
                payload_bytes,
                l4.bad_checksum,
            )?;
            let l4_total_len = tcp_hdr_len + payload_bytes.len();
            let (ip_buf, ip_len, ip_ethertype) =
                encode_ip_header_dual_stack(src_ip, dst_ip, l4_proto_num, l3, l4_total_len)?;
            let mut frame = Vec::with_capacity(
                l2_prefix_len(l2, ip_ethertype) + ip_len + l4_total_len + fcs_len,
            );
            write_l2_prefix(&mut frame, src_mac, dst_mac, l2, ip_ethertype);
            frame.extend_from_slice(&ip_buf[..ip_len]);
            frame.extend_from_slice(&tcp_hdr[..tcp_hdr_len]);
            frame.extend_from_slice(payload_bytes);
            append_optional_fcs(&mut frame, l2);
            Ok(frame)
        }
        _ => {
            let udp_hdr =
                encode_udp_header_stack(src_ip, dst_ip, src_port, dst_port, payload_bytes, l4)?;
            let l4_total_len = 8 + payload_bytes.len();
            let (ip_buf, ip_len, ip_ethertype) =
                encode_ip_header_dual_stack(src_ip, dst_ip, l4_proto_num, l3, l4_total_len)?;
            let mut frame = Vec::with_capacity(
                l2_prefix_len(l2, ip_ethertype) + ip_len + l4_total_len + fcs_len,
            );
            write_l2_prefix(&mut frame, src_mac, dst_mac, l2, ip_ethertype);
            frame.extend_from_slice(&ip_buf[..ip_len]);
            frame.extend_from_slice(&udp_hdr);
            frame.extend_from_slice(payload_bytes);
            append_optional_fcs(&mut frame, l2);
            Ok(frame)
        }
    }
}

/// Encodes either an IPv4 or IPv6 header onto a 56-byte stack buffer, returning `(buf, len, ethertype)`.
fn encode_ip_header_dual_stack(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    l3: &L3Modifiers,
    l4_and_payload_len: usize,
) -> Result<([u8; 56], usize, u16), CompilerError> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let (v4_header, len) = encode_ipv4_header_stack(
                src_v4.octets(),
                dst_v4.octets(),
                protocol,
                l3,
                l4_and_payload_len,
            )?;
            let mut header_buf = [0u8; 56];
            header_buf[..len].copy_from_slice(&v4_header[..len]);
            Ok((header_buf, len, 0x0800))
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let (v6_header, len) = encode_ipv6_header_stack(
                src_v6.octets(),
                dst_v6.octets(),
                protocol,
                l3,
                l4_and_payload_len,
            )?;
            Ok((v6_header, len, 0x86DD))
        }
        _ => Err(CompilerError::BackendError(
            "Source and Destination IP versions must match".to_string(),
        )),
    }
}

/// Wraps a serialized Layer 4 segment in IPv4/IPv6 + Layer 2 headers in a single allocation.
#[allow(
    clippy::too_many_arguments,
    reason = "internal single-allocation frame assembly helper taking header structs and payload slice"
)]
fn assemble_single_frame_with_l4_slice(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    l2: &L2Modifiers,
    l3: &L3Modifiers,
    l4_proto_num: u8,
    l4_segment: &[u8],
    fcs_len: usize,
) -> Result<Vec<u8>, CompilerError> {
    let (ip_buf, ip_len, ip_ethertype) =
        encode_ip_header_dual_stack(src_ip, dst_ip, l4_proto_num, l3, l4_segment.len())?;
    let mut frame =
        Vec::with_capacity(l2_prefix_len(l2, ip_ethertype) + ip_len + l4_segment.len() + fcs_len);
    write_l2_prefix(&mut frame, src_mac, dst_mac, l2, ip_ethertype);
    frame.extend_from_slice(&ip_buf[..ip_len]);
    frame.extend_from_slice(l4_segment);
    append_optional_fcs(&mut frame, l2);
    Ok(frame)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use core::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_oversized_ipv4_ipv6_udp_packets_rejected() {
        let l3 = L3Modifiers::default();
        assert!(build_ipv4_header([10, 0, 0, 1], [10, 0, 0, 2], 17, &l3, 65520).is_err());
        assert!(build_ipv6_header([0; 16], [0; 16], 17, &l3, 65536).is_err());
        let big = alloc::vec![0u8; 65530];
        assert!(
            build_udp_datagram(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                2000,
                &big,
            )
            .is_err()
        );
        assert!(
            build_udp_datagram(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                1000,
                2000,
                &big,
            )
            .is_err()
        );
    }

    #[test]
    fn test_ieee8023_crc32_and_fcs_trailer() {
        assert_eq!(ieee8023_crc32(b"123456789"), 0xCBF4_3926);
        let l2_good = L2Modifiers {
            fcs: true,
            ..L2Modifiers::default()
        };
        let l2_bad = L2Modifiers {
            bad_fcs: true,
            ..L2Modifiers::default()
        };
        let good = build_ethernet_and_l2([1; 6], [2; 6], &l2_good, 0x88B5, b"hi");
        let bad = build_ethernet_and_l2([1; 6], [2; 6], &l2_bad, 0x88B5, b"hi");
        assert_eq!(good.len(), 14 + 2 + 4);
        assert_eq!(bad.len(), 14 + 2 + 4);
        let good_crc = u32::from_le_bytes(good[16..20].try_into().unwrap());
        let bad_crc = u32::from_le_bytes(bad[16..20].try_into().unwrap());
        assert_eq!(good_crc ^ 0xFFFF_FFFF, bad_crc);
    }

    #[test]
    fn test_mpls_stack_eompls_and_ipv6_extensions() {
        let l2 = L2Modifiers {
            mpls_stack: alloc::vec![
                MplsSpec {
                    label: 100,
                    exp: Some(3),
                    bos: None,
                    ttl: Some(64),
                },
                MplsSpec {
                    label: 200,
                    exp: Some(1),
                    bos: None,
                    ttl: Some(32),
                },
            ],
            ..L2Modifiers::default()
        };
        let eompls =
            build_ieee8023_llc_frame([1; 6], [2; 6], &l2, 0x42, 0x42, 0x03, b"bpdu").unwrap();
        assert_eq!(&eompls[12..14], &0x8847u16.to_be_bytes());
        assert_eq!(
            (u32::from_be_bytes(eompls[14..18].try_into().unwrap()) >> 8) & 1,
            0
        );
        assert_eq!(
            (u32::from_be_bytes(eompls[18..22].try_into().unwrap()) >> 8) & 1,
            1
        );
        assert_eq!(&eompls[22..26], &[0, 0, 0, 0]);

        let l3 = L3Modifiers {
            router_alert: true,
            ipid: Some(0x1234),
            frag_offset: Some(8),
            mf: true,
            bad_ip_checksum: true,
            ..L3Modifiers::default()
        };
        let v4 = build_ipv4_header([10, 0, 0, 1], [10, 0, 0, 2], 17, &l3, 4).unwrap();
        assert_eq!(v4[0], 0x46);
        assert_eq!(&v4[20..24], &[0x94, 0x04, 0x00, 0x00]);
        assert_ne!(internet_checksum(&[&v4]), 0);

        let v6 = build_ipv6_header([0; 16], [0; 16], 17, &l3, 4).unwrap();
        assert_eq!(v6[6], 0); // Hop-by-Hop next header
        assert_eq!(v6[40], 44); // Fragment next header
        assert_eq!(v6[48], 17); // Inner protocol UDP
    }

    #[test]
    fn test_compact_tcp_options_and_negative_udp() {
        let opts = TcpOptions {
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            tsval: Some(100),
            tsecr: Some(50),
            sack_blocks: alloc::vec![(10, 20)],
            tcp_md5: None,
            tfo: Some(alloc::vec![1, 2, 3, 4]),
            tcp_ao: None,
            mptcp: None,
        };
        let encoded = encode_tcp_options(&opts).unwrap();
        assert_eq!(encoded.len() % 4, 0);
        assert!(encoded.len() <= 40);

        let compact_syn = TcpOptions {
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            tsval: Some(100),
            tsecr: Some(0),
            ..TcpOptions::default()
        };
        assert_eq!(encode_tcp_options(&compact_syn).unwrap().len(), 20);

        let l4_nocsum = L4Modifiers {
            no_checksum: true,
            ..L4Modifiers::default()
        };
        let udp_zero = build_udp_datagram_with_opts(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            1000,
            53,
            b"abc",
            &l4_nocsum,
        )
        .unwrap();
        assert_eq!(&udp_zero[6..8], &[0, 0]);
    }
}

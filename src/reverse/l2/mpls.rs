//! Multiprotocol Label Switching (MPLS, RFC 3032) Layer 2 shim header and standalone decompiler.
//!
//! This module implements RFC 3032 multi-label MPLS stack shim peeling ([`peel_mpls`]) including
//! RFC 4448 EoMPLS PWE3 control-word unwrapping and standalone `mpls` / multi-label stack
//! decompilation ([`dissect_mpls`], [`dissect_mpls_stack`]) for FrameAssembly's PCAP and PCAPNG
//! reverse decompiler (`EtherType 0x8847` unicast and `0x8848` multicast). It extracts each
//! 20-bit label (`mpls`), 3-bit experimental field (`exp`), bottom-of-stack bit (`bos`), and
//! 8-bit TTL (`mplsttl`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{L2Modifiers, MplsSpec, Protocol};
use crate::reverse::{ProtocolDissection, be_u16, be_u32, push_if, sd};

/// Peels one or more RFC 3032 MPLS shim headers (`0x8847` or `0x8848`, looping while `bos == 0`)
/// and optional RFC 4448 EoMPLS PWE3 control words from `bytes` at `*offset`, updating `*l2` and `*ethertype`.
pub(crate) fn peel_mpls(
    bytes: &[u8],
    dst_mac: [u8; 6],
    ethertype: &mut u16,
    offset: &mut usize,
    l2: &mut L2Modifiers,
) {
    if !matches!(*ethertype, 0x8847 | 0x8848) || *offset + 4 > bytes.len() {
        return;
    }
    let mut stack = Vec::new();
    while *offset + 4 <= bytes.len() && stack.len() < 16 {
        let shim = be_u32(bytes, *offset);
        let (label, exp, bos, mpls_ttl) = (
            shim >> 12,
            ((shim >> 9) & 0x07) as u8,
            ((shim >> 8) & 0x01) as u8,
            (shim & 0xFF) as u8,
        );
        stack.push(MplsSpec {
            label,
            exp: (exp != 0).then_some(exp),
            bos: Some(bos),
            ttl: (mpls_ttl != 64).then_some(mpls_ttl),
        });
        *offset += 4;
        if bos == 1 {
            break;
        }
    }
    let total = stack.len();
    for (idx, entry) in stack.iter_mut().enumerate() {
        let expected_bos = u8::from(idx + 1 == total);
        if entry.bos == Some(expected_bos) {
            entry.bos = None;
        }
    }
    l2.mpls = stack.first().cloned();
    l2.mpls_stack = stack;

    // Optional RFC 4448 EoMPLS 4-byte zero control word + 14-byte inner Ethernet header.
    if let Some(cw_hdr) = bytes.get(*offset..offset.saturating_add(18))
        && cw_hdr.get(..4) == Some(&[0x00, 0x00, 0x00, 0x00])
    {
        let inner_et = be_u16(cw_hdr, 16);
        let cw_body = bytes.get(offset.saturating_add(18)..).unwrap_or(&[]);
        let remaining = cw_body.len();
        let valid_cw = match inner_et {
            0x0800 => {
                cw_body.first().is_some_and(|&vihl| {
                    remaining >= 20 && (vihl >> 4) == 4 && usize::from(vihl & 0x0F) * 4 >= 20
                }) && usize::from(be_u16(cw_body, 2)) <= remaining
            }
            0x86DD => {
                cw_body
                    .first()
                    .is_some_and(|&v| remaining >= 40 && (v >> 4) == 6)
                    && 40usize.saturating_add(usize::from(be_u16(cw_body, 4))) <= remaining
            }
            0x0806 => {
                remaining >= 28
                    && cw_body.get(0..6) == Some(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04])
                    && matches!(cw_body.get(6..8), Some([0x00, 0x01 | 0x02]))
            }
            0x88CC => remaining >= 2,
            0x8809 => remaining >= 110 && cw_body.get(0..2) == Some(&[0x01, 0x01]),
            0x888E => remaining >= 4,
            0..=1500 => {
                usize::from(inner_et) >= 3
                    && usize::from(inner_et) <= remaining
                    && matches!(
                        cw_body.get(0..3),
                        Some([0x42, 0x42, 0x03] | [0xAA, 0xAA, 0x03])
                    )
            }
            _ => false,
        };
        if valid_cw {
            *offset = offset.saturating_add(18);
            *ethertype = inner_et;
            return;
        }
    }

    let body = bytes.get(*offset..).unwrap_or(&[]);
    let remaining = body.len();
    if remaining >= 28
        && body.get(0..6) == Some(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04])
        && matches!(body.get(6..8), Some([0x00, 0x01 | 0x02]))
    {
        *ethertype = 0x0806;
    } else if dst_mac == [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e] && remaining >= 2 {
        *ethertype = 0x88CC;
    } else if (3..=1500).contains(&remaining) && body.get(0..3) == Some(&[0x42, 0x42, 0x03]) {
        *ethertype = remaining as u16;
    } else if remaining >= 110 && body.get(0..2) == Some(&[0x01, 0x01]) {
        *ethertype = 0x8809;
    } else if dst_mac == [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03] && remaining >= 4 {
        *ethertype = 0x888E;
    } else if let Some(&version_ihl) = body.first() {
        match version_ihl >> 4 {
            4 if remaining >= 20 && usize::from(version_ihl & 0x0f) * 4 >= 20 => {
                let total_len = usize::from(be_u16(body, 2));
                let ihl = usize::from(version_ihl & 0x0f) * 4;
                if total_len >= ihl && total_len <= remaining {
                    *ethertype = 0x0800;
                }
            }
            6 if remaining >= 40 => {
                let payload_len = usize::from(be_u16(body, 4));
                if 40usize.saturating_add(payload_len) <= remaining
                    && body.get(7).is_some_and(|&hl| hl > 0)
                {
                    *ethertype = 0x86DD;
                }
            }
            _ => {}
        }
    }
}

/// Formats a standalone `mpls` [`ProtocolDissection`] from an [`MplsSpec`] and residual payload.
pub(crate) fn dissect_mpls(spec: &MplsSpec, residual: Vec<u8>) -> ProtocolDissection {
    let mut tokens = format!("mpls {}", spec.label);
    push_if(&mut tokens, "exp", spec.exp.unwrap_or(0), 0);
    push_if(&mut tokens, "bos", spec.bos.unwrap_or(1), 1);
    push_if(&mut tokens, "mplsttl", spec.ttl.unwrap_or(64), 64);
    sd(Protocol::Mpls, tokens, residual)
}

/// Formats a standalone single- or multi-label `mpls` [`ProtocolDissection`] from `stack` and
/// residual payload, eliding default `bos` flags (`0` on inner stack entries, `1` at bottom).
pub(crate) fn dissect_mpls_stack(stack: &[MplsSpec], residual: Vec<u8>) -> ProtocolDissection {
    if stack.is_empty() {
        return dissect_mpls(&MplsSpec::default(), residual);
    }
    let mut tokens = String::new();
    for (idx, spec) in stack.iter().enumerate() {
        if idx > 0 {
            tokens.push(' ');
        }
        let _ = write!(tokens, "mpls {}", spec.label);
        push_if(&mut tokens, "exp", spec.exp.unwrap_or(0), 0);
        let default_bos = u8::from(idx + 1 == stack.len());
        push_if(
            &mut tokens,
            "bos",
            spec.bos.unwrap_or(default_bos),
            default_bos,
        );
        push_if(&mut tokens, "mplsttl", spec.ttl.unwrap_or(64), 64);
    }
    sd(Protocol::Mpls, tokens, residual)
}

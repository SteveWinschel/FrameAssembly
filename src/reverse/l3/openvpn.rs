//! OpenVPN wire protocol Layer 3/4 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for OpenVPN (`openvpn`)
//! packets over UDP port `1194` or TCP port `1194` (with a 2-byte big-endian length prefix).
//! It validates the `(opcode << 3) | key_id` header and extracts `sessionid`, `pktid`, `peerid`,
//! and control/data channel payloads while preserving explicit `transport tcp`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, be_u32, be_u64, push_if, sd_tp};

/// Decompiles an OpenVPN UDP or TCP-framed payload (port `1194`) into a [`ProtocolDissection`].
pub(crate) fn dissect_openvpn(b: &[u8], is_tcp: bool) -> Option<ProtocolDissection> {
    let (slice, trailing): (&[u8], &[u8]) = if is_tcp {
        if b.len() < 3 {
            return None;
        }
        let plen = usize::from(be_u16(b, 0));
        if plen == 0 || 2 + plen > b.len() {
            return None;
        }
        (b.get(2..2 + plen)?, b.get(2 + plen..).unwrap_or(&[]))
    } else {
        (b, &[])
    };

    if slice.is_empty() {
        return None;
    }
    let opcode = slice[0] >> 3;
    let key_id = slice[0] & 0x07;
    let msg = match opcode {
        4 => "controlv1",
        5 => "ackv1",
        6 => "datav1",
        7 => "hardresetclientv2",
        8 => "hardresetserverv2",
        9 => "datav2",
        _ => return None,
    };

    let mut session_id: Option<u64> = None;
    let mut pkt_id: Option<u32> = None;
    let mut peer_id: Option<u32> = None;
    let rem_inner: &[u8] = match opcode {
        5 => {
            if slice.len() < 10 {
                return None;
            }
            session_id = Some(be_u64(slice, 1));
            let ack_len = usize::from(*slice.get(9)?);
            let mut pos = 10usize;
            if ack_len > 0 {
                let need = ack_len.checked_mul(4)?.checked_add(8)?;
                if pos.checked_add(need)? > slice.len() {
                    return None;
                }
                pkt_id = Some(be_u32(slice, pos));
                pos += need;
            }
            slice.get(pos..).unwrap_or(&[])
        }
        6 => {
            if slice.len() < 5 {
                return None;
            }
            pkt_id = Some(be_u32(slice, 1));
            let rest = slice.get(5..).unwrap_or(&[]);
            if rest == [0u8; 16].as_slice() {
                &[]
            } else {
                rest
            }
        }
        9 => {
            if slice.len() < 8 {
                return None;
            }
            peer_id = Some(u32::from_be_bytes([0, slice[1], slice[2], slice[3]]));
            pkt_id = Some(be_u32(slice, 4));
            let rest = slice.get(8..).unwrap_or(&[]);
            if rest == [0u8; 16].as_slice() {
                &[]
            } else {
                rest
            }
        }
        _ => {
            if slice.len() < 10 {
                return None;
            }
            session_id = Some(be_u64(slice, 1));
            let ack_len = usize::from(*slice.get(9)?);
            let ack_bytes = if ack_len > 0 {
                ack_len.checked_mul(4)?.checked_add(8)?
            } else {
                0
            };
            let mut pos = 10usize.checked_add(ack_bytes)?;
            if pos > slice.len() {
                return None;
            }
            if pos + 4 <= slice.len() {
                pkt_id = Some(be_u32(slice, pos));
                pos += 4;
            }
            slice.get(pos..).unwrap_or(&[])
        }
    };

    let mut rem = Vec::with_capacity(rem_inner.len() + trailing.len());
    rem.extend_from_slice(rem_inner);
    rem.extend_from_slice(trailing);

    let mut t = String::from("openvpn");
    if msg != "hardresetclientv2" {
        t.push(' ');
        t.push_str(msg);
    }
    push_if(&mut t, "keyid", key_id, 0);
    if let Some(s) = session_id {
        push_if(&mut t, "sessionid", s, 1);
    }
    if let Some(p) = pkt_id {
        push_if(&mut t, "pktid", p, 1);
    }
    if let Some(pr) = peer_id {
        push_if(&mut t, "peerid", pr, 1);
    }

    Some(sd_tp(
        Protocol::Openvpn,
        t,
        rem,
        is_tcp.then_some(TransportProto::Tcp),
    ))
}

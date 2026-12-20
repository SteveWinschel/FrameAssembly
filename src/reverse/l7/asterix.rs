//! EUROCONTROL ASTERIX (`asterix`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for EUROCONTROL ASTERIX Data Blocks over
//! UDP or TCP port `8600` and universal L4 transport carriers. It validates the 3-byte header
//! (`cat` and exact 16-bit big-endian length matching `payload.len()`), reads the FSPEC and Data
//! Item `010` (`sac`, `sic`) octets, and elides defaults (`cat 48`, `sac 1`, `sic 2`) for exact
//! 1:1 roundtrip `.frasm` reconstruction.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::builders::l7::asterix::{ASTERIX_FSPEC_SAC_SIC, DEFAULT_CAT, DEFAULT_SAC, DEFAULT_SIC};
use crate::reverse::{ProtocolDissection, sd_tp};

/// Dissects a EUROCONTROL ASTERIX Data Block payload into canonical `.frasm` tokens.
pub(crate) fn dissect_asterix(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Udp {
        None
    } else if transport == TransportProto::Tcp {
        Some(TransportProto::Tcp)
    } else {
        return None;
    };

    if src_port != 8600 && dst_port != 8600 && !transport.is_universal_carrier() {
        return None;
    }

    if payload.len() < 6 {
        return None;
    }
    let block_len = usize::from(super::checked_be_u16(payload, 1)?);
    if block_len != payload.len() {
        return None;
    }
    let valid_layout = (payload.len() == 6 && payload[3] == ASTERIX_FSPEC_SAC_SIC)
        || (payload.len() == 9 && payload[3] == 0xC0 && payload[6..9] == [0, 0, 0]);
    if !valid_layout {
        return None;
    }

    let cat = payload[0];
    let sac = payload[4];
    let sic = payload[5];

    let mut tokens = String::from("asterix");
    if cat != DEFAULT_CAT {
        let _ = write!(tokens, " cat {}", cat);
    }
    if sac != DEFAULT_SAC {
        let _ = write!(tokens, " sac {}", sac);
    }
    if sic != DEFAULT_SIC {
        let _ = write!(tokens, " sic {}", sic);
    }

    Some(sd_tp(
        Protocol::Asterix,
        tokens,
        Vec::new(),
        explicit_transport,
    ))
}

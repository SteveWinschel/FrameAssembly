//! Ethernet POWERLINK (`epl`, EPSG DS 301) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for EPSG DS 301 Ethernet
//! POWERLINK (`epl`, EtherType `0x88AB`) frames. It decodes the 3-byte POWERLINK header
//! (`MessageType`, `Destination` node ID, `Source` node ID) across `soc` (`0x01`), `preq`
//! (`0x03`), `pres` (`0x04`), `soa` (`0x05`), and `asnd` (`0x06`), eliding per-message defaults
//! and synthetic ASnd stubs for exact roundtrip parity.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l2::epl::DEFAULT_EPL_ASND_BODY;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Decompiles an EPSG DS 301 `epl` Ethernet payload (`EtherType = 0x88AB`) into `.frasm`.
pub(crate) fn dissect_epl(bytes: &[u8]) -> Option<ProtocolDissection> {
    if bytes.len() < 3 {
        return None;
    }
    let msg_type = *bytes.first()? & 0x7F;
    let dst_node = *bytes.get(1)?;
    let src_node = *bytes.get(2)?;

    let (kw, def_dst, def_src, residual): (&str, u8, u8, Vec<u8>) = match msg_type {
        0x01 => {
            if bytes.len() < 22 {
                return None;
            }
            ("", 0xFF, 0xF0, bytes.get(22..)?.to_vec())
        }
        0x03 => {
            if bytes.len() < 10 {
                return None;
            }
            (" preq", 1, 0xF0, bytes.get(10..)?.to_vec())
        }
        0x04 => {
            if bytes.len() < 10 {
                return None;
            }
            (" pres", 0xFF, 1, bytes.get(10..)?.to_vec())
        }
        0x05 => {
            if bytes.len() < 29 {
                return None;
            }
            (" soa", 0xFF, 0xF0, bytes.get(29..)?.to_vec())
        }
        0x06 => {
            if bytes.len() < 4 {
                return None;
            }
            let service_id = *bytes.get(3)?;
            let tail = bytes.get(4..)?;
            let payload = if service_id == 0x04 && tail == DEFAULT_EPL_ASND_BODY {
                Vec::new()
            } else {
                tail.to_vec()
            };
            (" asnd", 0xF0, 1, payload)
        }
        _ => return None,
    };

    let mut tokens = String::from("epl");
    tokens.push_str(kw);
    push_if(&mut tokens, "dstnode", dst_node, def_dst);
    push_if(&mut tokens, "srcnode", src_node, def_src);

    Some(sd(Protocol::Epl, tokens, residual))
}

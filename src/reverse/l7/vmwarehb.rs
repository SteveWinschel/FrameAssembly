//! VMware ESXi Heartbeat (`vmwarehb`) reverse decompiler.
//!
//! Standard: VMware vSphere/ESXi Heartbeat UDP 902 (Wireshark packet-vmware-hb.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 4-byte zero host key preserved in `DEFAULT_BODY`.
const DEFAULT_HOSTKEY: &[u8] = &[0u8; 4];

/// Attempts to dissect a `vmwarehb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vmwarehb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let tail_off = payload.len().checked_sub(16)?;
    if tail_off < 12 {
        return None;
    }
    let magic = c_le_u32(payload, 0)?;
    let buildnum = c_le_u32(payload, 4)?;
    let serverid = c_le_u32(payload, 8)?;
    let hostkey = payload.get(12..tail_off)?;
    let changegen = c_le_u32(payload, tail_off)?;
    let specgen = c_le_u32(payload, tail_off.checked_add(4)?)?;
    let bundlever = c_le_u32(payload, tail_off.checked_add(8)?)?;
    let hbcounter = c_le_u32(payload, tail_off.checked_add(12)?)?;

    let mut tokens = String::from("vmwarehb");
    push_if(&mut tokens, "magic", magic, 1);
    push_if(&mut tokens, "buildnum", buildnum, 0);
    push_if(&mut tokens, "serverid", serverid, 0);
    push_bytes_if(&mut tokens, "hostkey", hostkey, DEFAULT_HOSTKEY);
    push_if(&mut tokens, "changegen", changegen, 0);
    push_if(&mut tokens, "specgen", specgen, 0);
    push_if(&mut tokens, "bundlever", bundlever, 0);
    push_if(&mut tokens, "hbcounter", hbcounter, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Vmwarehb,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}

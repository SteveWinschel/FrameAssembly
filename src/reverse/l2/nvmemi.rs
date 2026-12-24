//! NVMe-MI over MCTP (`nvmemi`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an NVMe-MI (`msgtype = 0x04`, `>= 25` bytes total) payload over MCTP.
pub(crate) fn dissect_nvmemi(mctp: &[u8]) -> Option<ProtocolDissection> {
    if mctp.len() < 25 || mctp[0] != 0x01 || (mctp[4] & 0x7F) != 0x04 {
        return None;
    }
    let b0 = mctp[5];
    let ror = (b0 & 0x80) != 0;
    let nmimt = (b0 >> 3) & 0x0F;
    let csi = b0 & 0x01;
    let opcode = mctp[9];
    let dword0 = c_le_u32(mctp, 13)?;
    let dword1 = c_le_u32(mctp, 17)?;
    let mut t = String::from("nvmemi");
    push_if(&mut t, "dsteid", mctp[1], 10);
    push_if(&mut t, "srceid", mctp[2], 11);
    if ror {
        t.push_str(" ror");
    }
    push_if(&mut t, "nmimt", nmimt, 1);
    push_if(&mut t, "csi", csi, 0);
    push_if(&mut t, "opcode", opcode, 0);
    push_if(&mut t, "dword0", dword0, 0);
    push_if(&mut t, "dword1", dword1, 0);
    Some(sd(Protocol::Nvmemi, t, mctp[25..].to_vec()))
}

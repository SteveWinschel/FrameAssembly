//! Server Message Block Version 1 (`smb1`, MS-CIFS) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for legacy SMBv1 / CIFS (`smb1`)
//! packets carried over TCP or universal L4 ports `445` and `139`. Validates the 4-byte
//! NetBIOS Session Message framing header and `\xFFSMB` signature, decodes command (`negotiate`,
//! `sessionsetup`, `treeconnect`, `echo`, `trans2`), `response` flag, `ntstatus`, `tid`, `uid`,
//! `mid`, and Negotiate `dialect` strings while preserving trailing bytes cleanly in
//! `residual_payload`.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, push_hex, push_if, sd_tp};

use super::push_str_mod;

/// Dissects an MS-CIFS `\xFFSMB` SMBv1 PDU (`port == 445 || port == 139`).
pub(crate) fn dissect_smb1(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let is_smb_port = matches!(src_port, 445 | 139) || matches!(dst_port, 445 | 139);
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || !is_smb_port
        || payload.len() < 39
    {
        return None;
    }

    if payload[0] != 0x00 || payload.get(4..8) != Some(b"\xFFSMB") {
        return None;
    }

    let nb_len = (usize::from(payload[1]) << 16) | usize::from(be_u16(payload, 2));
    let nb_end = 4usize.checked_add(nb_len)?;
    if nb_len < 35 || nb_end > payload.len() {
        return None;
    }

    let cmd = payload[8];
    let cmd_kw = match cmd {
        0x72 => "negotiate",
        0x73 => "sessionsetup",
        0x75 => "treeconnect",
        0x2B => "echo",
        0x32 => "trans2",
        _ => return None,
    };

    let nt_status = u32::from_le_bytes([payload[9], payload[10], payload[11], payload[12]]);
    let flags = payload[13];
    let is_resp = (flags & 0x80) != 0;
    let tid = u16::from_le_bytes([payload[28], payload[29]]);
    let uid = u16::from_le_bytes([payload[32], payload[33]]);
    let mid = u16::from_le_bytes([payload[34], payload[35]]);

    let mut dialect_str: Option<&str> = None;
    if cmd == 0x72 && !is_resp {
        let wc = usize::from(payload[36]);
        let bc_off = 37usize.checked_add(wc.checked_mul(2)?)?;
        if let Some(bc_slice) = payload.get(bc_off..bc_off + 2) {
            let bc = usize::from(u16::from_le_bytes([bc_slice[0], bc_slice[1]]));
            let data_start = bc_off + 2;
            let data_end = data_start.saturating_add(bc).min(nb_end);
            if let Some(data) = payload.get(data_start..data_end)
                && data.first() == Some(&0x02)
            {
                let rest = data.get(1..)?;
                let nul_pos = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                if let Ok(s) = core::str::from_utf8(&rest[..nul_pos]) {
                    dialect_str = Some(s);
                }
            }
        }
    }

    let server_src =
        matches!(src_port, 445 | 139) && !matches!(dst_port, 445 | 139);
    let mut tokens = String::from("smb1");
    if cmd_kw != "negotiate" {
        tokens.push(' ');
        tokens.push_str(cmd_kw);
    }
    if is_resp && !server_src {
        tokens.push_str(" response");
    } else if is_resp && server_src {
        // Server polarity implies response; omit `response` only when `server_src` matches, or keep explicit if needed.
        // Keeping `response` explicit ensures host-reversed edits compile identically too.
    }
    push_hex(&mut tokens, "ntstatus", u64::from(nt_status), 0, 8);
    push_if(&mut tokens, "tid", tid, 0);
    push_if(&mut tokens, "uid", uid, 0);
    push_if(&mut tokens, "mid", mid, 1);
    if let Some(d) = dialect_str
        && d != "NT LM 0.12"
    {
        push_str_mod(&mut tokens, "dialect", d);
    }

    let explicit_tp = transport.is_universal_carrier().then_some(transport);
    let residual = payload.get(nb_end..)?.to_vec();
    Some(sd_tp(Protocol::Smb1, tokens, residual, explicit_tp))
}

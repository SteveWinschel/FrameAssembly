//! Server Message Block Version 1 / CIFS (`smb1`, MS-CIFS) Layer 7 wire builder.
//!
//! Synthesizes MS-CIFS Server Message Block Version 1 (`smb1`) frames carried over TCP ports
//! `445` and `139`. Prepends the 4-byte NetBIOS Session Message framing header followed by the
//! `\xFFSMB` 32-byte SMBv1 header (`Command`, `Status`, `Flags`, `Flags2`, `TID`, `PID`, `UID`,
//! `MID`) and valid parameter/byte blocks for `negotiate` (`\x02NT LM 0.12\x00`), `sessionsetup`,
//! `treeconnect`, `echo`, and `trans2` commands and responses.
//!
//! Canonical `.frasm` syntax:
//! `a -> b smb1 [negotiate | sessionsetup | treeconnect | echo | trans2] [response] [ntstatus <u32>] [tid <u16>] [uid <u16>] [mid <u16>] [dialect "<str>"]`

use alloc::vec::Vec;

use crate::ast::Smb1Spec;
use crate::builders::WireContext;

/// Builds an MS-CIFS SMBv1 Layer 7 payload (4-byte NetBIOS session framing + `\xFFSMB` PDU).
pub fn build_smb1_payload(
    ctx: &WireContext,
    spec: &Smb1Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cmd_str = spec.cmd.unwrap_or("negotiate");
    let cmd_byte: u8 = match cmd_str {
        "sessionsetup" => 0x73,
        "treeconnect" => 0x75,
        "echo" => 0x2B,
        "trans2" => 0x32,
        _ => 0x72,
    };

    let server_src =
        (ctx.src_port == 445 || ctx.src_port == 139) && !(ctx.dst_port == 445 || ctx.dst_port == 139);
    let is_resp = spec.is_response || server_src;
    let nt_status = spec.nt_status.unwrap_or(0);
    let tid = spec.tid.unwrap_or(0);
    let uid = spec.uid.unwrap_or(0);
    let mid = spec.mid.unwrap_or(1);
    let dialect = spec.dialect.unwrap_or("NT LM 0.12");

    let mut smb = Vec::with_capacity(96);
    // 32-byte SMBv1 Header: Protocol="\xFFSMB", Command, Status(LE), Flags, Flags2(LE), ...
    smb.extend_from_slice(b"\xFFSMB");
    smb.push(cmd_byte);
    smb.extend_from_slice(&nt_status.to_le_bytes());
    smb.push(if is_resp { 0x98 } else { 0x18 }); // Flags: Reply(0x80) | Canonicalized | Case-Insensitive
    smb.extend_from_slice(&0xC853_u16.to_le_bytes()); // Flags2: Unicode | NT Status | Extended Sec
    smb.extend_from_slice(&0_u16.to_le_bytes()); // PIDHigh
    smb.extend_from_slice(&[0u8; 8]); // SecurityFeatures
    smb.extend_from_slice(&0_u16.to_le_bytes()); // Reserved
    smb.extend_from_slice(&tid.to_le_bytes());
    smb.extend_from_slice(&1_u16.to_le_bytes()); // PIDLow
    smb.extend_from_slice(&uid.to_le_bytes());
    smb.extend_from_slice(&mid.to_le_bytes());

    match cmd_byte {
        0x72 if !is_resp => {
            // Negotiate Request: WordCount=0, ByteCount = 2 + dialect.len(), Dialect entry `0x02 <str> 0x00`.
            let dbytes = dialect.as_bytes();
            let dlen = dbytes.len().min(255);
            let byte_count = (2 + dlen) as u16;
            smb.push(0); // WordCount
            smb.extend_from_slice(&byte_count.to_le_bytes());
            smb.push(0x02);
            smb.extend_from_slice(&dbytes[..dlen]);
            smb.push(0x00);
        }
        0x72 => {
            // Negotiate Response: WordCount=17 (34 bytes of capability words), ByteCount=0.
            smb.push(17);
            smb.extend_from_slice(&0_u16.to_le_bytes()); // DialectIndex
            smb.push(0x03); // SecurityMode
            smb.extend_from_slice(&50_u16.to_le_bytes()); // MaxMpxCount
            smb.extend_from_slice(&1_u16.to_le_bytes()); // MaxNumberVcs
            smb.extend_from_slice(&4356_u32.to_le_bytes()); // MaxBufferSize
            smb.extend_from_slice(&65536_u32.to_le_bytes()); // MaxRawSize
            smb.extend_from_slice(&0_u32.to_le_bytes()); // SessionKey
            smb.extend_from_slice(&0x8000_F3FD_u32.to_le_bytes()); // Capabilities
            smb.extend_from_slice(&[0u8; 11]); // SystemTime(8B) + ServerTimeZone(2B) + ChallengeLen(1B)
            smb.extend_from_slice(&0_u16.to_le_bytes()); // ByteCount
        }
        0x73 => {
            let wc: u8 = if is_resp { 3 } else { 12 };
            smb.push(wc);
            smb.resize(smb.len() + usize::from(wc) * 2, 0x00);
            smb.extend_from_slice(&0_u16.to_le_bytes());
        }
        0x75 => {
            let wc: u8 = if is_resp { 3 } else { 4 };
            smb.push(wc);
            smb.resize(smb.len() + usize::from(wc) * 2, 0x00);
            smb.extend_from_slice(&0_u16.to_le_bytes());
        }
        0x2B => {
            smb.push(1); // WordCount=1 (EchoCount or SequenceNumber)
            smb.extend_from_slice(&1_u16.to_le_bytes());
            smb.extend_from_slice(&0_u16.to_le_bytes());
        }
        0x32 => {
            let wc: u8 = if is_resp { 10 } else { 15 };
            smb.push(wc);
            smb.resize(smb.len() + usize::from(wc) * 2, 0x00);
            smb.extend_from_slice(&0_u16.to_le_bytes());
        }
        _ => {
            smb.push(0);
            smb.extend_from_slice(&0_u16.to_le_bytes());
        }
    }

    let nb_len = smb.len().min(0xFF_FFFF);
    let mut out = Vec::with_capacity(4 + smb.len() + payload_bytes.len());
    out.push(0x00);
    out.push(((nb_len >> 16) & 0xFF) as u8);
    out.extend_from_slice(&((nb_len & 0xFFFF) as u16).to_be_bytes());
    out.extend_from_slice(&smb);

    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

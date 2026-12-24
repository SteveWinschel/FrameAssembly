//! Android Debug Bridge Transport Protocol (`adb`) Layer 7 wire payload builder.
//!
//! Standard: Android ADB Wire Protocol (TCP 5555).

use alloc::vec::Vec;

use crate::ast::AdbSpec;
use crate::builders::WireContext;

/// Default NUL-terminated ADB `CNXN` banner payload.
const DEFAULT_DATA: &[u8] = b"host::\0";

/// Computes the ADB 32-bit additive sum-of-bytes payload checksum.
pub(crate) fn adb_checksum(data: &[u8]) -> u32 {
    data.iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Maps a 4-byte ASCII ADB command string into wire bytes (defaulting to `CNXN`).
fn encode_cmd(cmd: &str) -> [u8; 4] {
    let mut out = *b"CNXN";
    let b = cmd.as_bytes();
    if b.len() == 4 && b.iter().all(|c| c.is_ascii_graphic()) {
        out.copy_from_slice(b);
    }
    out
}

/// Builds an `adb` wire payload from `spec` and `payload_bytes`.
pub fn build_adb_payload(
    _ctx: &WireContext<'_>,
    spec: &AdbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cmd_bytes = encode_cmd(spec.cmd.unwrap_or("CNXN"));
    let cmd_le = u32::from_le_bytes(cmd_bytes);
    let arg0 = spec.arg0.unwrap_or(0x0100_0000);
    let arg1 = spec.arg1.unwrap_or(4096);
    let data_buf = match spec.data {
        Some(s) => {
            crate::parser::ident::unescape_bytes(s).unwrap_or_else(|_| s.as_bytes().to_vec())
        }
        None => DEFAULT_DATA.to_vec(),
    };
    let datalen = spec
        .datalen
        .unwrap_or_else(|| u32::try_from(data_buf.len()).unwrap_or(u32::MAX));
    let datacrc = spec.datacrc.unwrap_or_else(|| adb_checksum(&data_buf));
    let magic = spec.magic.unwrap_or(cmd_le ^ 0xFFFF_FFFF);

    let mut body = Vec::with_capacity(24 + data_buf.len() + payload_bytes.len());
    body.extend_from_slice(&cmd_bytes);
    body.extend_from_slice(&arg0.to_le_bytes());
    body.extend_from_slice(&arg1.to_le_bytes());
    body.extend_from_slice(&datalen.to_le_bytes());
    body.extend_from_slice(&datacrc.to_le_bytes());
    body.extend_from_slice(&magic.to_le_bytes());
    body.extend_from_slice(&data_buf);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}

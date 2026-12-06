//! collectd Binary Network Protocol (`collectd`, UDP port `25826`) Layer 7 wire builder.
//!
//! Synthesizes collectd binary network monitoring packets carried over UDP destination port
//! `25826`. Encodes standard binary TLVs: Host (`0x0000`, NUL-terminated string), Time (`0x0001`,
//! 64-bit timestamp), Plugin (`0x0002`, NUL-terminated string), Type (`0x0004`, NUL-terminated
//! string), Values (`0x0006` carrying either `1` Gauge IEEE-754 little-endian `f64` or `0` Counter
//! big-endian `u64`), and Interval (`0x0007`, 64-bit big-endian seconds).
//!
//! Canonical `.frasm` syntax:
//! `a -> b collectd [hostname "<str>"] [plugin "<str>"] [type "<str>"] [gauge | counter] [value <str>] [interval <u64>]`

use alloc::vec::Vec;

use crate::ast::CollectdSpec;
use crate::builders::WireContext;

/// Appends a NUL-terminated ASCII string TLV (`Type u16`, `TotalLen u16`, `<bytes>\0`).
fn push_collectd_str_tlv(out: &mut Vec<u8>, tlv_type: u16, text: &str) {
    let raw = text.as_bytes();
    let len = raw.len().min(u16::MAX as usize - 5);
    let total_len = (4 + len + 1) as u16;
    out.extend_from_slice(&tlv_type.to_be_bytes());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&raw[..len]);
    out.push(0x00);
}

/// Appends a 12-byte big-endian unsigned 64-bit integer TLV (`Type u16`, `Len=12`, `Value u64`).
fn push_collectd_u64_tlv(out: &mut Vec<u8>, tlv_type: u16, value: u64) {
    out.extend_from_slice(&tlv_type.to_be_bytes());
    out.extend_from_slice(&12_u16.to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
}

/// Builds a collectd binary TLV payload over UDP port `25826`.
pub fn build_collectd_payload(
    _ctx: &WireContext,
    spec: &CollectdSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let hostname = spec.hostname.unwrap_or("localhost");
    let plugin = spec.plugin.unwrap_or("cpu");
    let data_type = spec.data_type.unwrap_or("gauge");
    let is_counter = spec.val_kind == Some("counter");
    let value_str = spec.value.unwrap_or("1");
    let interval = spec.interval.unwrap_or(10);

    let mut out = Vec::with_capacity(96 + payload_bytes.len());
    push_collectd_str_tlv(&mut out, 0x0000, hostname);
    push_collectd_u64_tlv(&mut out, 0x0001, 1_700_000_000);
    push_collectd_str_tlv(&mut out, 0x0002, plugin);
    push_collectd_str_tlv(&mut out, 0x0004, data_type);

    // Values TLV (`0x0006`): Header (4B) + Count (2B=1) + Type (1B: 0=Counter, 1=Gauge) + Value (8B).
    out.extend_from_slice(&0x0006_u16.to_be_bytes());
    out.extend_from_slice(&15_u16.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes()); // 1 value entry
    if is_counter {
        out.push(0x00); // Counter (big-endian u64)
        let num = value_str.trim().parse::<u64>().unwrap_or(1);
        out.extend_from_slice(&num.to_be_bytes());
    } else {
        out.push(0x01); // Gauge (little-endian IEEE-754 f64)
        let num = value_str.trim().parse::<f64>().unwrap_or(1.0);
        out.extend_from_slice(&num.to_le_bytes());
    }

    push_collectd_u64_tlv(&mut out, 0x0007, interval);

    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}

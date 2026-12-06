//! collectd Binary Network Protocol (`collectd`, UDP port `25826`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for collectd binary network monitoring
//! packets carried over UDP or universal L4 port `25826`. Parses Host (`0x0000`), Time (`0x0001`),
//! Plugin (`0x0002`), Type (`0x0004`), Values (`0x0006`), and Interval (`0x0007`) TLVs, emits
//! strict `hostname` modifiers (never `host`), elides default field values, and preserves
//! trailing bytes cleanly in `residual_payload`.

use alloc::format;
use alloc::string::{String, ToString};

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, be_u64, push_if, sd_tp};

use super::push_str_mod;

/// Extracts a trimmed NUL-terminated UTF-8 string from a collectd string TLV value.
fn decode_collectd_str(val: &[u8]) -> Option<&str> {
    let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
    core::str::from_utf8(trimmed).ok()
}

/// Dissects a `collectd` binary TLV stream (`port == 25826`).
pub(crate) fn dissect_collectd(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Udp || transport.is_universal_carrier())
        || (src_port != 25826 && dst_port != 25826)
        || payload.len() < 12
    {
        return None;
    }

    let mut hostname: Option<&str> = None;
    let mut plugin: Option<&str> = None;
    let mut data_type: Option<&str> = None;
    let mut is_counter = false;
    let mut val_str: Option<String> = None;
    let mut interval: Option<u64> = None;
    let mut tlv_count = 0usize;
    let mut pos = 0usize;

    while pos + 4 <= payload.len() {
        let tlv_type = be_u16(payload, pos);
        let tlv_len = usize::from(be_u16(payload, pos + 2));
        if tlv_len < 4 || pos + tlv_len > payload.len() {
            break;
        }
        let val = payload.get(pos + 4..pos + tlv_len)?;
        match tlv_type {
            0x0000 => {
                if hostname.is_none() {
                    hostname = decode_collectd_str(val);
                }
                tlv_count += 1;
            }
            0x0001 | 0x0008 => {
                if val.len() != 8 {
                    break;
                }
                tlv_count += 1;
            }
            0x0002 => {
                if plugin.is_none() {
                    plugin = decode_collectd_str(val);
                }
                tlv_count += 1;
            }
            0x0004 => {
                if data_type.is_none() {
                    data_type = decode_collectd_str(val);
                }
                tlv_count += 1;
            }
            0x0006 => {
                if val.len() < 11 {
                    break;
                }
                let count = usize::from(be_u16(val, 0));
                let entry_end = 2usize.checked_add(count)?;
                if val.len() < entry_end.checked_add(count.checked_mul(8)?)? {
                    break;
                }
                if count >= 1 && val_str.is_none() {
                    let vkind = val[2];
                    let vbytes = val.get(entry_end..entry_end + 8)?;
                    let arr: [u8; 8] = vbytes.try_into().ok()?;
                    if vkind == 0 {
                        is_counter = true;
                        val_str = Some(format!("{}", u64::from_be_bytes(arr)));
                    } else if vkind == 1 {
                        is_counter = false;
                        let f = f64::from_le_bytes(arr);
                        if f.is_finite() {
                            val_str = Some(format!("{f}"));
                        }
                    }
                }
                tlv_count += 1;
            }
            0x0007 | 0x0009 => {
                if val.len() != 8 {
                    break;
                }
                if tlv_type == 0x0007 && interval.is_none() {
                    interval = Some(be_u64(val, 0));
                }
                tlv_count += 1;
            }
            0x0003 | 0x0005 | 0x0100 | 0x0101 => {
                tlv_count += 1;
            }
            _ => break,
        }
        pos += tlv_len;
    }

    if tlv_count < 2 {
        return None;
    }

    let mut tokens = String::from("collectd");
    if let Some(h) = hostname
        && h != "localhost"
    {
        push_str_mod(&mut tokens, "hostname", h);
    }
    if let Some(p) = plugin
        && p != "cpu"
    {
        push_str_mod(&mut tokens, "plugin", p);
    }
    if let Some(dt) = data_type
        && dt != "gauge"
    {
        push_str_mod(&mut tokens, "type", dt);
    }
    if is_counter {
        tokens.push_str(" counter");
    }
    if let Some(v) = val_str
        && v != "1"
    {
        let num_str = v.to_string();
        push_str_mod(&mut tokens, "value", &num_str);
    }
    if let Some(iv) = interval {
        push_if(&mut tokens, "interval", iv, 10);
    }

    let explicit_tp = transport.is_universal_carrier().then_some(transport);
    let residual = payload.get(pos..)?.to_vec();
    Some(sd_tp(Protocol::Collectd, tokens, residual, explicit_tp))
}

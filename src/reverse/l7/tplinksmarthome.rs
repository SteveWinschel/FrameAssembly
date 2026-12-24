//! TP-Link Kasa Smart Home Protocol (`tplinksmarthome`) reverse decompiler.
//!
//! Standard: TP-Link Smart Home Autokey XOR-171 JSON Protocol (UDP 9999).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes ciphertext bytes using TP-Link's autokey XOR cipher starting at `0xAB`.
fn xor_decode(cipher: &[u8]) -> Vec<u8> {
    let mut key = 0xabu8;
    let mut out = Vec::with_capacity(cipher.len());
    for &c in cipher {
        out.push(c ^ key);
        key = c;
    }
    out
}

/// Extracts a JSON string value for `"key":"val"` from `json`.
fn json_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = alloc::format!("\"{key}\":\"");
    let start = json.find(&needle)?.checked_add(needle.len())?;
    let end = json.get(start..)?.find('"')?;
    json.get(start..start + end)
}

/// Extracts a JSON signed integer value for `"key":num` from `json`.
fn json_i64(json: &str, key: &str) -> Option<i64> {
    let needle = alloc::format!("\"{key}\":");
    let start = json.find(&needle)?.checked_add(needle.len())?;
    let rest = json.get(start..)?.trim_start();
    let end = rest
        .bytes()
        .position(|b| !matches!(b, b'-' | b'0'..=b'9'))
        .unwrap_or(rest.len());
    rest.get(..end)?.parse().ok()
}

/// Attempts to dissect a `tplinksmarthome` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tplinksmarthome(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 || (*payload.first()? ^ 0xab) != b'{' {
        return None;
    }
    let dec = xor_decode(payload);
    let json = core::str::from_utf8(&dec).ok()?;
    let json_end = json.rfind('}')?.checked_add(1)?;
    let obj = json.get(..json_end)?;

    let mut tokens = String::from("tplinksmarthome");
    if obj == "{\"system\":{\"get_sysinfo\":{}}}" {
        // Bare default.
    } else if obj.starts_with("{\"system\":{\"set_relay_state\":")
        && let Some(st) = json_i64(obj, "state")
        && let Ok(st_u8) = u8::try_from(st)
    {
        push_flag_if(&mut tokens, "setrelay", true);
        push_if(&mut tokens, "relaystate", st_u8, 1);
    } else if obj.starts_with("{\"system\":{\"set_led_off\":")
        && let Some(off) = json_i64(obj, "off")
        && let Ok(off_u8) = u8::try_from(off)
    {
        push_if(&mut tokens, "ledoff", off_u8, 0);
    } else if obj.starts_with("{\"system\":{\"set_dev_alias\":")
        && let Some(alias) = json_str(obj, "alias")
    {
        push_str_if(&mut tokens, "alias", alias, "");
    } else if obj == "{\"emeter\":{\"get_realtime\":{}}}" {
        push_flag_if(&mut tokens, "emeter", true);
    } else if obj.starts_with("{\"emeter\":{\"get_realtime\":{") {
        push_flag_if(&mut tokens, "emeter", true);
        if let Some(p) = json_i64(obj, "power_mw")
            && let Ok(p_u32) = u32::try_from(p)
        {
            push_if(&mut tokens, "powermw", p_u32, 0);
        }
        if let Some(v) = json_i64(obj, "voltage_mv")
            && let Ok(v_u32) = u32::try_from(v)
        {
            push_if(&mut tokens, "voltagemv", v_u32, 120_000);
        }
        if let Some(c) = json_i64(obj, "current_ma")
            && let Ok(c_u32) = u32::try_from(c)
        {
            push_if(&mut tokens, "currentma", c_u32, 0);
        }
    } else if obj.starts_with("{\"system\":{\"get_sysinfo\":{") {
        if let Some(v) = json_str(obj, "alias") {
            push_str_if(&mut tokens, "alias", v, "");
        }
        if let Some(v) = json_str(obj, "deviceId") {
            push_str_if(&mut tokens, "deviceid", v, "");
        }
        if let Some(v) = json_str(obj, "model") {
            push_str_if(&mut tokens, "model", v, "HS110");
        }
        if let Some(v) = json_str(obj, "sw_ver") {
            push_str_if(&mut tokens, "swver", v, "");
        }
        if let Some(v) = json_str(obj, "hw_ver") {
            push_str_if(&mut tokens, "hwver", v, "");
        }
        if let Some(v) = json_i64(obj, "rssi")
            && let Ok(v_i32) = i32::try_from(v)
        {
            push_if(&mut tokens, "rssi", v_i32, -50);
        }
        if let Some(v) = json_i64(obj, "relay_state")
            && let Ok(v_u8) = u8::try_from(v)
        {
            push_if(&mut tokens, "relaystate", v_u8, 1);
        }
        if let Some(v) = json_i64(obj, "led_off")
            && let Ok(v_u8) = u8::try_from(v)
        {
            push_if(&mut tokens, "ledoff", v_u8, 0);
        }
    } else {
        push_str_if(&mut tokens, "rawjson", obj, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Tplinksmarthome,
        tokens,
        residual_payload: payload.get(json_end..)?.to_vec(),
        explicit_transport: None,
    })
}

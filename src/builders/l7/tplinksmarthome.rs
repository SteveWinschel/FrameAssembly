//! TP-Link Kasa Smart Home Protocol (`tplinksmarthome`) wire payload builder.
//!
//! Standard: TP-Link Smart Home Autokey XOR-171 JSON Protocol (UDP 9999).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::TplinksmarthomeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tplinksmarthome` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xd0, 0xf2, 0x81, 0xf8, 0x8b, 0xff, 0x9a, 0xf7, 0xd5, 0xef, 0x94, 0xb6, 0xd1, 0xb4, 0xc0, 0x9f,
    0xec, 0x95, 0xe6, 0x8f, 0xe1, 0x87, 0xe8, 0xca, 0xf0, 0x8b, 0xf6, 0x8b, 0xf6,
];

/// Encodes plaintext bytes using TP-Link's autokey XOR cipher starting at `0xAB`.
fn xor_encode(plain: &[u8]) -> Vec<u8> {
    let mut key = 0xabu8;
    let mut out = Vec::with_capacity(plain.len());
    for &b in plain {
        let c = b ^ key;
        out.push(c);
        key = c;
    }
    out
}

/// Builds a `tplinksmarthome` wire payload from `spec` and `payload_bytes`.
pub fn build_tplinksmarthome_payload(
    _ctx: &WireContext<'_>,
    spec: &TplinksmarthomeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TplinksmarthomeSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let json = if let Some(raw) = spec.rawjson
        && !raw.is_empty()
    {
        String::from(raw)
    } else if spec.setrelay
        || (spec.relaystate.is_some()
            && spec.deviceid.is_none()
            && spec.model.is_none()
            && spec.swver.is_none()
            && spec.hwver.is_none()
            && spec.rssi.is_none())
    {
        format!(
            "{{\"system\":{{\"set_relay_state\":{{\"state\":{}}}}}}}",
            spec.relaystate.unwrap_or(1)
        )
    } else if let Some(led) = spec.ledoff
        && spec.deviceid.is_none()
        && spec.model.is_none()
        && spec.swver.is_none()
        && spec.hwver.is_none()
        && spec.rssi.is_none()
    {
        format!("{{\"system\":{{\"set_led_off\":{{\"off\":{led}}}}}}}")
    } else if let Some(alias) = spec.alias
        && spec.deviceid.is_none()
        && spec.model.is_none()
        && spec.swver.is_none()
        && spec.hwver.is_none()
        && spec.rssi.is_none()
    {
        format!("{{\"system\":{{\"set_dev_alias\":{{\"alias\":\"{alias}\"}}}}}}")
    } else if spec.emeter
        || spec.powermw.is_some()
        || spec.voltagemv.is_some()
        || spec.currentma.is_some()
    {
        if spec.powermw.is_none() && spec.voltagemv.is_none() && spec.currentma.is_none() {
            String::from("{\"emeter\":{\"get_realtime\":{}}}")
        } else {
            format!(
                "{{\"emeter\":{{\"get_realtime\":{{\"power_mw\":{},\"voltage_mv\":{},\"current_ma\":{}}}}}}}",
                spec.powermw.unwrap_or(0),
                spec.voltagemv.unwrap_or(120_000),
                spec.currentma.unwrap_or(0)
            )
        }
    } else if spec.deviceid.is_some()
        || spec.model.is_some()
        || spec.swver.is_some()
        || spec.hwver.is_some()
        || spec.rssi.is_some()
    {
        let mut inner = String::new();
        let mut sep = "";
        let mut push_s = |k: &str, v: &str| {
            let _ = write!(inner, "{sep}\"{k}\":\"{v}\"");
            sep = ",";
        };
        if let Some(v) = spec.alias {
            push_s("alias", v);
        }
        if let Some(v) = spec.deviceid {
            push_s("deviceId", v);
        }
        if let Some(v) = spec.model {
            push_s("model", v);
        }
        if let Some(v) = spec.swver {
            push_s("sw_ver", v);
        }
        if let Some(v) = spec.hwver {
            push_s("hw_ver", v);
        }
        if let Some(v) = spec.rssi {
            let _ = write!(inner, "{sep}\"rssi\":{v}");
            sep = ",";
        }
        if let Some(v) = spec.relaystate {
            let _ = write!(inner, "{sep}\"relay_state\":{v}");
            sep = ",";
        }
        if let Some(v) = spec.ledoff {
            let _ = write!(inner, "{sep}\"led_off\":{v}");
        }
        format!("{{\"system\":{{\"get_sysinfo\":{{{inner}}}}}}}")
    } else {
        String::from("{\"system\":{\"get_sysinfo\":{}}}")
    };

    let enc = xor_encode(json.as_bytes());
    let mut out = Vec::with_capacity(enc.len() + payload_bytes.len());
    out.extend_from_slice(&enc);
    out.extend_from_slice(payload_bytes);
    out
}

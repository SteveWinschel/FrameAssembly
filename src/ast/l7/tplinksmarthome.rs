//! TP-Link Kasa Smart Home Protocol (`tplinksmarthome`) Abstract Syntax Tree definitions.
//!
//! Standard: TP-Link Kasa Smart Home XOR-JSON LAN Protocol (UDP 9999). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// TP-Link Kasa Smart Home Protocol (`tplinksmarthome`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TplinksmarthomeSpec<'a> {
    /// Emit {"system":{"get_sysinfo":{}}} discovery query (default) (`getsysinfo`, range/enum: `bool`).
    pub getsysinfo: bool,
    /// Switch relay state for set_relay_state (0=off, 1=on) (`relaystate`, range/enum: `0|1`).
    pub relaystate: Option<u8>,
    /// Emit system.set_relay_state command (`setrelay`, range/enum: `bool`).
    pub setrelay: bool,
    /// Indicator LED state (set_led_off) (`ledoff`, range/enum: `0|1`).
    pub ledoff: Option<u8>,
    /// Device alias name (set_dev_alias) (`alias`, range/enum: `utf8`).
    pub alias: Option<&'a str>,
    /// 40-hex device ID for sysinfo responses (`deviceid`, range/enum: `hex`).
    pub deviceid: Option<&'a str>,
    /// Hardware model string (`model`, range/enum: `utf8`).
    pub model: Option<&'a str>,
    /// Firmware version string (`swver`, range/enum: `utf8`).
    pub swver: Option<&'a str>,
    /// Hardware version string (`hwver`, range/enum: `utf8`).
    pub hwver: Option<&'a str>,
    /// Wi-Fi RSSI in dBm (`rssi`, range/enum: `-120..0`).
    pub rssi: Option<i32>,
    /// Emit emeter.get_realtime energy query (`emeter`, range/enum: `bool`).
    pub emeter: bool,
    /// Reported realtime power (milliwatts) (`powermw`, range/enum: `0..4000000`).
    pub powermw: Option<u32>,
    /// Reported realtime voltage (millivolts) (`voltagemv`, range/enum: `0..300000`).
    pub voltagemv: Option<u32>,
    /// Reported realtime current (milliamps) (`currentma`, range/enum: `0..30000`).
    pub currentma: Option<u32>,
    /// Raw JSON command/response before XOR-171 autokey encoding (`rawjson`, range/enum: `json`).
    pub rawjson: Option<&'a str>,
}

impl<'a> TplinksmarthomeSpec<'a> {
    /// Applies a single parsed `tplinksmarthome` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("getsysinfo", FieldVal::Flag) => self.getsysinfo = true,
            ("relaystate", FieldVal::U64(v)) => {
                self.relaystate = Some(u8::try_from(*v).map_err(|_| "relaystate out of range")?)
            }
            ("setrelay", FieldVal::Flag) => self.setrelay = true,
            ("ledoff", FieldVal::U64(v)) => {
                self.ledoff = Some(u8::try_from(*v).map_err(|_| "ledoff out of range")?)
            }
            ("alias", FieldVal::Str(v)) => self.alias = Some(*v),
            ("deviceid", FieldVal::Str(v)) => self.deviceid = Some(*v),
            ("model", FieldVal::Str(v)) => self.model = Some(*v),
            ("swver", FieldVal::Str(v)) => self.swver = Some(*v),
            ("hwver", FieldVal::Str(v)) => self.hwver = Some(*v),
            ("rssi", FieldVal::I64(v)) => {
                self.rssi = Some(i32::try_from(*v).map_err(|_| "rssi out of range")?)
            }
            ("emeter", FieldVal::Flag) => self.emeter = true,
            ("powermw", FieldVal::U64(v)) => {
                self.powermw = Some(u32::try_from(*v).map_err(|_| "powermw out of range")?)
            }
            ("voltagemv", FieldVal::U64(v)) => {
                self.voltagemv = Some(u32::try_from(*v).map_err(|_| "voltagemv out of range")?)
            }
            ("currentma", FieldVal::U64(v)) => {
                self.currentma = Some(u32::try_from(*v).map_err(|_| "currentma out of range")?)
            }
            ("rawjson", FieldVal::Str(v)) => self.rawjson = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

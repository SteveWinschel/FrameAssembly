//! Nortel / Avaya Discovery Protocol (SONMP) (`sonmp`) Abstract Syntax Tree definitions.
//!
//! Standard: Nortel SONMP / Bay Networks NDP (SNAP 00:00:81 PID 0x01A2). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Nortel / Avaya Discovery Protocol (SONMP) (`sonmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SonmpSpec {
    /// Advertised switch IP address (`ipaddr`, range/enum: `IPv4`).
    pub ipaddr: Option<IpAddr>,
    /// 24-bit segment ID (`segmentid`, range/enum: `0..16777215`).
    pub segmentid: Option<u32>,
    /// Chassis type code (`chassis`, range/enum: `0..255`).
    pub chassis: Option<u8>,
    /// Backplane type code (`backplane`, range/enum: `0..255`).
    pub backplane: Option<u8>,
    /// Node state (1=Topology Change, 2=Heartbeat, 3=New) (`state`, range/enum: `0..255`).
    pub state: Option<u8>,
    /// Number of links (`numlinks`, range/enum: `0..255`).
    pub numlinks: Option<u8>,
    /// Slot index (`slot`, range/enum: `0..255`).
    pub slot: Option<u8>,
    /// Port index (`port`, range/enum: `0..255`).
    pub port: Option<u8>,
    /// Local segment hello (dst 01:00:81:00:01:01) (`local`, range/enum: `bool`).
    pub local: Option<bool>,
    /// Global ring hello (dst 01:00:81:00:01:00) (`global`, range/enum: `bool`).
    pub global: Option<bool>,
}

impl<'a> SonmpSpec {
    /// Applies a single parsed `sonmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ipaddr", FieldVal::Ip(v)) => self.ipaddr = Some(*v),
            ("segmentid", FieldVal::U64(v)) => {
                self.segmentid = Some(u32::try_from(*v).map_err(|_| "segmentid out of range")?)
            }
            ("chassis", FieldVal::U64(v)) => {
                self.chassis = Some(u8::try_from(*v).map_err(|_| "chassis out of range")?)
            }
            ("backplane", FieldVal::U64(v)) => {
                self.backplane = Some(u8::try_from(*v).map_err(|_| "backplane out of range")?)
            }
            ("state", FieldVal::U64(v)) => {
                self.state = Some(u8::try_from(*v).map_err(|_| "state out of range")?)
            }
            ("numlinks", FieldVal::U64(v)) => {
                self.numlinks = Some(u8::try_from(*v).map_err(|_| "numlinks out of range")?)
            }
            ("slot", FieldVal::U64(v)) => {
                self.slot = Some(u8::try_from(*v).map_err(|_| "slot out of range")?)
            }
            ("port", FieldVal::U64(v)) => {
                self.port = Some(u8::try_from(*v).map_err(|_| "port out of range")?)
            }
            ("local", FieldVal::Bool(v)) => self.local = Some(*v),
            ("local", FieldVal::Flag) => self.local = Some(true),
            ("global", FieldVal::Bool(v)) => self.global = Some(*v),
            ("global", FieldVal::Flag) => self.global = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

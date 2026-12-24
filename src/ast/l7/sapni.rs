//! SAP Network Interface (SAP NI) (`sapni`) Abstract Syntax Tree definitions.
//!
//! Standard: SAP Network Interface (NI) Framing Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SAP Network Interface (SAP NI) (`sapni`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SapniSpec<'a> {
    /// SAP NI control message kind (ping='NI_PING\0', pong='NI_PONG\0') (`cmd`, range/enum: `ping|pong|route|raw|error`).
    pub cmd: Option<&'a str>,
    /// NI 4-byte big-endian payload length prefix (auto-computed if omitted) (`length`, range/enum: `0..=65535`).
    pub length: Option<u32>,
    /// Control string payload (NUL-terminated when cmd=ping/pong/raw) (`msgtext`, range/enum: `0..255 ASCII chars`).
    pub msgtext: Option<&'a str>,
    /// Append trailing NUL byte to ASCII control payload (`nulterm`, range/enum: `true|false`).
    pub nulterm: Option<bool>,
    /// SAP NI protocol version byte (used for NI_ROUTE payloads) (`niversion`, range/enum: `30..=45`).
    pub niversion: Option<u8>,
    /// SAPRouter route header version (`routever`, range/enum: `1..=4`).
    pub routever: Option<u8>,
    /// Total route hop count in NI_ROUTE header (`entries`, range/enum: `0..=255`).
    pub entries: Option<u8>,
    /// Talk mode (0=MSG_IO, 1=RAW_IO, 2=ROUT_IO) (`talkmode`, range/enum: `0..=2`).
    pub talkmode: Option<u8>,
    /// Remaining route nodes counter (`restnodes`, range/enum: `0..=255`).
    pub restnodes: Option<u8>,
    /// Current byte offset within route string (`routeoffset`, range/enum: `0..=65535`).
    pub routeoffset: Option<u32>,
    /// NI error code for NI_RTERR payloads (`errcode`, range/enum: `-1000..=1000`).
    pub errcode: Option<i32>,
}

impl<'a> SapniSpec<'a> {
    /// Applies a single parsed `sapni` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("msgtext", FieldVal::Str(v)) => self.msgtext = Some(*v),
            ("nulterm", FieldVal::Bool(v)) => self.nulterm = Some(*v),
            ("nulterm", FieldVal::Flag) => self.nulterm = Some(true),
            ("niversion", FieldVal::U64(v)) => {
                self.niversion = Some(u8::try_from(*v).map_err(|_| "niversion out of range")?)
            }
            ("routever", FieldVal::U64(v)) => {
                self.routever = Some(u8::try_from(*v).map_err(|_| "routever out of range")?)
            }
            ("entries", FieldVal::U64(v)) => {
                self.entries = Some(u8::try_from(*v).map_err(|_| "entries out of range")?)
            }
            ("talkmode", FieldVal::U64(v)) => {
                self.talkmode = Some(u8::try_from(*v).map_err(|_| "talkmode out of range")?)
            }
            ("restnodes", FieldVal::U64(v)) => {
                self.restnodes = Some(u8::try_from(*v).map_err(|_| "restnodes out of range")?)
            }
            ("routeoffset", FieldVal::U64(v)) => {
                self.routeoffset = Some(u32::try_from(*v).map_err(|_| "routeoffset out of range")?)
            }
            ("errcode", FieldVal::I64(v)) => {
                self.errcode = Some(i32::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

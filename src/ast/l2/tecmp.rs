//! Technica Engineering Capture Module Protocol (TECMP) (`tecmp`) Abstract Syntax Tree definitions.
//!
//! Standard: Technica Engineering TECMP v1.7+. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Technica Engineering Capture Module Protocol (TECMP) (`tecmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TecmpSpec<'a> {
    /// Capture module ID (cm_id) (`deviceid`, range/enum: `0..=65535`).
    pub deviceid: Option<u16>,
    /// Per-device packet counter (`counter`, range/enum: `0..=65535`).
    pub counter: Option<u16>,
    /// TECMP protocol version (3 for v1.x) (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// TECMP message type (0x03 Logging Stream) (`msgtype`, range/enum: `ctrl|statuscm|statusbus|logstream|config|replay|u8`).
    pub msgtype: Option<&'a str>,
    /// Captured bus data type (0x0002 CAN) (`datatype`, range/enum: `can|canfd|lin|flexray|eth|analog|uart|i2c|spi|u16`).
    pub datatype: Option<&'a str>,
    /// Device flags (EOS=0x0001, SOS=0x0002, Spy=0x0004, Multi=0x0008) (`devflags`, range/enum: `0..=65535`).
    pub devflags: Option<u16>,
    /// Hardware interface/channel ID (`interfaceid`, range/enum: `0..=4294967295`).
    pub interfaceid: Option<u32>,
    /// 64-bit ns timestamp (MSB=unsync flag) (`timestamp`, range/enum: `0..=u64::MAX`).
    pub timestamp: Option<u64>,
    /// Per-entry data flags (TX, Overflow, CRC error, etc.) (`dataflags`, range/enum: `0..=65535`).
    pub dataflags: Option<u16>,
    /// CAN arbitration ID (default 0x123) (`canid`, range/enum: `0..=536870911`).
    pub canid: Option<u32>,
    /// Captured bus frame payload bytes (`data`, range/enum: `0..=64 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TecmpSpec<'a> {
    /// Applies a single parsed `tecmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("deviceid", FieldVal::U64(v)) => {
                self.deviceid = Some(u16::try_from(*v).map_err(|_| "deviceid out of range")?)
            }
            ("counter", FieldVal::U64(v)) => {
                self.counter = Some(u16::try_from(*v).map_err(|_| "counter out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("datatype", FieldVal::Str(v)) => self.datatype = Some(*v),
            ("devflags", FieldVal::U64(v)) => {
                self.devflags = Some(u16::try_from(*v).map_err(|_| "devflags out of range")?)
            }
            ("interfaceid", FieldVal::U64(v)) => {
                self.interfaceid = Some(u32::try_from(*v).map_err(|_| "interfaceid out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("dataflags", FieldVal::U64(v)) => {
                self.dataflags = Some(u16::try_from(*v).map_err(|_| "dataflags out of range")?)
            }
            ("canid", FieldVal::U64(v)) => {
                self.canid = Some(u32::try_from(*v).map_err(|_| "canid out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

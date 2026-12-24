//! Mitsubishi Seamless Message Protocol (SLMP) (`slmp`) Abstract Syntax Tree definitions.
//!
//! Standard: Mitsubishi CC-Link IE / SLMP 3E Binary (EtherType 0x88D1 / TCP+UDP 5007). Layer: `L2` (`L2OptionalUdp`).

use crate::ast::field_bag::FieldVal;

/// Mitsubishi Seamless Message Protocol (SLMP) (`slmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlmpSpec {
    /// Frame subheader (0x5000=3E req, 0xD000=3E rsp) (`subheader`, range/enum: `0..65535`).
    pub subheader: Option<u16>,
    /// Network number (`netno`, range/enum: `0..255`).
    pub netno: Option<u8>,
    /// PC/PLC number (0xFF=own station) (`plcno`, range/enum: `0..255`).
    pub plcno: Option<u8>,
    /// Request destination module I/O number (0x03FF) (`iomodule`, range/enum: `0..65535`).
    pub iomodule: Option<u16>,
    /// Request destination station number (`stationno`, range/enum: `0..255`).
    pub stationno: Option<u8>,
    /// Request data length (LE) (`dlen`, range/enum: `2..65535`).
    pub dlen: Option<u16>,
    /// Monitoring timer in 250ms units (`timer`, range/enum: `0..65535`).
    pub timer: Option<u16>,
    /// SLMP command (0x0401=BatchRead, 0x1401=BatchWrite) (`cmd`, range/enum: `0..65535`).
    pub cmd: Option<u16>,
    /// Subcommand (0x0000=word, 0x0001=bit) (`subcmd`, range/enum: `0..65535`).
    pub subcmd: Option<u16>,
}

impl<'a> SlmpSpec {
    /// Applies a single parsed `slmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subheader", FieldVal::U64(v)) => {
                self.subheader = Some(u16::try_from(*v).map_err(|_| "subheader out of range")?);
            }
            ("netno", FieldVal::U64(v)) => {
                self.netno = Some(u8::try_from(*v).map_err(|_| "netno out of range")?);
            }
            ("plcno", FieldVal::U64(v)) => {
                self.plcno = Some(u8::try_from(*v).map_err(|_| "plcno out of range")?);
            }
            ("iomodule", FieldVal::U64(v)) => {
                self.iomodule = Some(u16::try_from(*v).map_err(|_| "iomodule out of range")?);
            }
            ("stationno", FieldVal::U64(v)) => {
                self.stationno = Some(u8::try_from(*v).map_err(|_| "stationno out of range")?);
            }
            ("dlen", FieldVal::U64(v)) => {
                self.dlen = Some(u16::try_from(*v).map_err(|_| "dlen out of range")?);
            }
            ("timer", FieldVal::U64(v)) => {
                self.timer = Some(u16::try_from(*v).map_err(|_| "timer out of range")?);
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u16::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("subcmd", FieldVal::U64(v)) => {
                self.subcmd = Some(u16::try_from(*v).map_err(|_| "subcmd out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

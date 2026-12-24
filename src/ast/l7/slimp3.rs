//! SliMP3 / Squeezebox Streaming Protocol (`slimp3`) Abstract Syntax Tree definitions.
//!
//! Standard: Logitech / Slim Devices SliMP3 Protocol (UDP 3483/1069). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SliMP3 / Squeezebox Streaming Protocol (`slimp3`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Slimp3Spec<'a> {
    /// SliMP3 opcode char ('h','i','l','a','s','d','2','m') (`opcode`, range/enum: `hello|ir|display|ack|stream|discovery|i2c|data`).
    pub opcode: Option<&'a str>,
    /// Player device ID (`deviceid`, range/enum: `1..16`).
    pub deviceid: Option<u8>,
    /// Firmware revision byte (`revision`, range/enum: `0..255`).
    pub revision: Option<u8>,
    /// Player MAC address (6 bytes) (`macaddr`, range/enum: `mac`).
    pub macaddr: Option<[u8; 6]>,
    /// 32-bit IR remote button code (`ircode`, range/enum: `0..4294967295`).
    pub ircode: Option<u32>,
    /// IR timestamp tick (`irtime`, range/enum: `0..4294967295`).
    pub irtime: Option<u32>,
    /// IR protocol format byte (`irformat`, range/enum: `0..255`).
    pub irformat: Option<u8>,
    /// VFD display text content (`displaytext`, range/enum: `utf8`).
    pub displaytext: Option<&'a str>,
    /// Stream control code (`streamctrl`, range/enum: `0..3`).
    pub streamctrl: Option<u8>,
    /// MP3 data frame sequence (`dataseq`, range/enum: `0..65535`).
    pub dataseq: Option<u16>,
    /// Audio/display payload bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> Slimp3Spec<'a> {
    /// Applies a single parsed `slimp3` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::Str(v)) => self.opcode = Some(*v),
            ("deviceid", FieldVal::U64(v)) => {
                self.deviceid = Some(u8::try_from(*v).map_err(|_| "deviceid out of range")?)
            }
            ("revision", FieldVal::U64(v)) => {
                self.revision = Some(u8::try_from(*v).map_err(|_| "revision out of range")?)
            }
            ("macaddr", FieldVal::Mac(v)) => self.macaddr = Some(*v),
            ("ircode", FieldVal::U64(v)) => {
                self.ircode = Some(u32::try_from(*v).map_err(|_| "ircode out of range")?)
            }
            ("irtime", FieldVal::U64(v)) => {
                self.irtime = Some(u32::try_from(*v).map_err(|_| "irtime out of range")?)
            }
            ("irformat", FieldVal::U64(v)) => {
                self.irformat = Some(u8::try_from(*v).map_err(|_| "irformat out of range")?)
            }
            ("displaytext", FieldVal::Str(v)) => self.displaytext = Some(*v),
            ("streamctrl", FieldVal::U64(v)) => {
                self.streamctrl = Some(u8::try_from(*v).map_err(|_| "streamctrl out of range")?)
            }
            ("dataseq", FieldVal::U64(v)) => {
                self.dataseq = Some(u16::try_from(*v).map_err(|_| "dataseq out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

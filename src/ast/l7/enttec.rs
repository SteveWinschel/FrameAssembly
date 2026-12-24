//! ENTTEC DMX-over-Ethernet (ESP) (`enttec`) Abstract Syntax Tree definitions.
//!
//! Standard: ENTTEC ESP Specification. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ENTTEC DMX-over-Ethernet (ESP) (`enttec`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnttecSpec<'a> {
    /// 4-byte ASCII opcode (ESDD, ESPP, ESPR) (`head`, range/enum: `dmxdata|poll|pollreply|u32`).
    pub head: Option<&'a str>,
    /// DMX universe index (`universe`, range/enum: `0..=255`).
    pub universe: Option<u8>,
    /// DMX512 start code (`startcode`, range/enum: `0..=255`).
    pub startcode: Option<u8>,
    /// Data encoding byte (0x00 raw, 0x02 RLE) (`datatype`, range/enum: `raw|rle|u8`).
    pub datatype: Option<&'a str>,
    /// DMX channel bytes (`dmx`, range/enum: `0..=512 bytes`).
    pub dmx: Option<Vec<u8>>,
    /// Poll reply type byte (for ESPP) (`replytype`, range/enum: `0..=255`).
    pub replytype: Option<u8>,
    /// PollReply node MAC (`nodemac`, range/enum: `MAC`).
    pub nodemac: Option<&'a str>,
    /// PollReply node type (`nodetype`, range/enum: `0..=65535`).
    pub nodetype: Option<u16>,
    /// PollReply firmware version (`version`, range/enum: `0..=255`).
    pub version: Option<u8>,
    /// PollReply DIP switch settings (`switches`, range/enum: `0..=255`).
    pub switches: Option<u8>,
}

impl<'a> EnttecSpec<'a> {
    /// Applies a single parsed `enttec` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("head", FieldVal::Str(v)) => self.head = Some(*v),
            ("universe", FieldVal::U64(v)) => {
                self.universe = Some(u8::try_from(*v).map_err(|_| "universe out of range")?)
            }
            ("startcode", FieldVal::U64(v)) => {
                self.startcode = Some(u8::try_from(*v).map_err(|_| "startcode out of range")?)
            }
            ("datatype", FieldVal::Str(v)) => self.datatype = Some(*v),
            ("dmx", FieldVal::Bytes(v)) => self.dmx = Some(v.clone()),
            ("replytype", FieldVal::U64(v)) => {
                self.replytype = Some(u8::try_from(*v).map_err(|_| "replytype out of range")?)
            }
            ("nodemac", FieldVal::Str(v)) => self.nodemac = Some(*v),
            ("nodetype", FieldVal::U64(v)) => {
                self.nodetype = Some(u16::try_from(*v).map_err(|_| "nodetype out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("switches", FieldVal::U64(v)) => {
                self.switches = Some(u8::try_from(*v).map_err(|_| "switches out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

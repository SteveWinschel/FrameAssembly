//! Art-Net (DMX512 over UDP) (`artnet`) Abstract Syntax Tree definitions.
//!
//! Standard: Artistic Licence Art-Net 4. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Art-Net (DMX512 over UDP) (`artnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArtnetSpec<'a> {
    /// Art-Net 16-bit little-endian OpCode (`opcode`, range/enum: `artpoll|artpollreply|artdmx|artsync|artnzs|artaddress|artdiagdata|u16`).
    pub opcode: Option<&'a str>,
    /// Art-Net protocol version (big-endian) (`version`, range/enum: `0..=65535`).
    pub version: Option<u16>,
    /// ArtDmx sequence number for packet ordering (`seqno`, range/enum: `0..=255`).
    pub seqno: Option<u8>,
    /// Physical input DMX512 port index (`physical`, range/enum: `0..=255`).
    pub physical: Option<u8>,
    /// Low 4 bits of SubUni universe address (`universe`, range/enum: `0..=15`).
    pub universe: Option<u8>,
    /// High 4 bits of SubUni subnet address (`subnet`, range/enum: `0..=15`).
    pub subnet: Option<u8>,
    /// 7-bit Net address (bits 8..14 of Port-Address) (`net`, range/enum: `0..=127`).
    pub net: Option<u8>,
    /// Raw DMX512 channel level bytes (`dmx`, range/enum: `1..=512 bytes (even length preferred)`).
    pub dmx: Option<Vec<u8>>,
    /// DMX512 channel count (padded to bytes if dmx omitted) (`channels`, range/enum: `2..=512`).
    pub channels: Option<u16>,
    /// ArtPollReply short node name (`shortname`, range/enum: `0..=17 ASCII`).
    pub shortname: Option<&'a str>,
    /// ArtPollReply long node name (`longname`, range/enum: `0..=63 ASCII`).
    pub longname: Option<&'a str>,
    /// ArtPoll TalkToMe flag byte (`talktome`, range/enum: `0..=255`).
    pub talktome: Option<u8>,
    /// ArtPoll/ArtDiagData diagnostic priority (`priority`, range/enum: `0..=255`).
    pub priority: Option<u8>,
}

impl<'a> ArtnetSpec<'a> {
    /// Applies a single parsed `artnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::Str(v)) => self.opcode = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("physical", FieldVal::U64(v)) => {
                self.physical = Some(u8::try_from(*v).map_err(|_| "physical out of range")?)
            }
            ("universe", FieldVal::U64(v)) => {
                self.universe = Some(u8::try_from(*v).map_err(|_| "universe out of range")?)
            }
            ("subnet", FieldVal::U64(v)) => {
                self.subnet = Some(u8::try_from(*v).map_err(|_| "subnet out of range")?)
            }
            ("net", FieldVal::U64(v)) => {
                self.net = Some(u8::try_from(*v).map_err(|_| "net out of range")?)
            }
            ("dmx", FieldVal::Bytes(v)) => self.dmx = Some(v.clone()),
            ("channels", FieldVal::U64(v)) => {
                self.channels = Some(u16::try_from(*v).map_err(|_| "channels out of range")?)
            }
            ("shortname", FieldVal::Str(v)) => self.shortname = Some(*v),
            ("longname", FieldVal::Str(v)) => self.longname = Some(*v),
            ("talktome", FieldVal::U64(v)) => {
                self.talktome = Some(u8::try_from(*v).map_err(|_| "talktome out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

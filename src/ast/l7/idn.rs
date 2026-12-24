//! ILDA Digital Network (`idn`) Abstract Syntax Tree definitions.
//!
//! Standard: ILDA Digital Network Stream Specification (IDN-Hello, UDP 7255). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ILDA Digital Network (`idn`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdnSpec<'a> {
    /// IDN command code (0x10=ScanRequest, 0x11=ScanResponse, 0x40=RTMessage) (`command`, range/enum: `0..255`).
    pub command: Option<u8>,
    /// Header flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Packet sequence counter (`sequence`, range/enum: `0..65535`).
    pub sequence: Option<u16>,
    /// Optional channel message total size (`totalsize`, range/enum: `0..65535`).
    pub totalsize: Option<u16>,
    /// Target IDN channel ID (`channelid`, range/enum: `0..63`).
    pub channelid: Option<u8>,
    /// Channel message chunk type (`chunktype`, range/enum: `0..255`).
    pub chunktype: Option<u8>,
    /// Microsecond stream timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Logical service ID (`serviceid`, range/enum: `0..255`).
    pub serviceid: Option<u8>,
    /// Service data mode (`servicemode`, range/enum: `0..255`).
    pub servicemode: Option<u8>,
    /// Device unit name in ScanResponse (`unitname`, range/enum: `0..20 bytes`).
    pub unitname: Option<&'a str>,
}

impl<'a> IdnSpec<'a> {
    /// Applies a single parsed `idn` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u16::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("totalsize", FieldVal::U64(v)) => {
                self.totalsize = Some(u16::try_from(*v).map_err(|_| "totalsize out of range")?);
            }
            ("channelid", FieldVal::U64(v)) => {
                self.channelid = Some(u8::try_from(*v).map_err(|_| "channelid out of range")?);
            }
            ("chunktype", FieldVal::U64(v)) => {
                self.chunktype = Some(u8::try_from(*v).map_err(|_| "chunktype out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u8::try_from(*v).map_err(|_| "serviceid out of range")?);
            }
            ("servicemode", FieldVal::U64(v)) => {
                self.servicemode = Some(u8::try_from(*v).map_err(|_| "servicemode out of range")?);
            }
            ("unitname", FieldVal::Str(v)) => self.unitname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

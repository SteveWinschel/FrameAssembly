//! GigE Vision Streaming Protocol (`gvsp`) Abstract Syntax Tree definitions.
//!
//! Standard: AIA GigE Vision Standard 2.0 (GVSP, UDP 20202). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// GigE Vision Streaming Protocol (`gvsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GvspSpec {
    /// GVSP packet status code (0=SUCCESS) (`status`, range/enum: `0..65535`).
    pub status: Option<u16>,
    /// 16-bit image block ID (v1) (`blockid`, range/enum: `0..65535`).
    pub blockid: Option<u16>,
    /// Packet format (1=DATA_LEADER, 2=DATA_TRAILER, 3=DATA_PAYLOAD) (`format`, range/enum: `0..255`).
    pub format: Option<u8>,
    /// 24-bit packet ID inside block (`packetid`, range/enum: `0..16777215`).
    pub packetid: Option<u32>,
    /// Leader payload type (1=IMAGE) (`payloadtype`, range/enum: `0..65535`).
    pub payloadtype: Option<u16>,
    /// 64-bit leader timestamp (`timestamp`, range/enum: `0..18446744073709551615`).
    pub timestamp: Option<u64>,
    /// Image pixel format code (`pixelformat`, range/enum: `0..4294967295`).
    pub pixelformat: Option<u32>,
    /// Image width in pixels (`sizex`, range/enum: `0..4294967295`).
    pub sizex: Option<u32>,
    /// Image height in pixels (`sizey`, range/enum: `0..4294967295`).
    pub sizey: Option<u32>,
    /// Image X offset (`offsetx`, range/enum: `0..4294967295`).
    pub offsetx: Option<u32>,
    /// Image Y offset (`offsety`, range/enum: `0..4294967295`).
    pub offsety: Option<u32>,
}

impl<'a> GvspSpec {
    /// Applies a single parsed `gvsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("blockid", FieldVal::U64(v)) => {
                self.blockid = Some(u16::try_from(*v).map_err(|_| "blockid out of range")?);
            }
            ("format", FieldVal::U64(v)) => {
                self.format = Some(u8::try_from(*v).map_err(|_| "format out of range")?);
            }
            ("packetid", FieldVal::U64(v)) => {
                self.packetid = Some(u32::try_from(*v).map_err(|_| "packetid out of range")?);
            }
            ("payloadtype", FieldVal::U64(v)) => {
                self.payloadtype = Some(u16::try_from(*v).map_err(|_| "payloadtype out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("pixelformat", FieldVal::U64(v)) => {
                self.pixelformat = Some(u32::try_from(*v).map_err(|_| "pixelformat out of range")?);
            }
            ("sizex", FieldVal::U64(v)) => {
                self.sizex = Some(u32::try_from(*v).map_err(|_| "sizex out of range")?);
            }
            ("sizey", FieldVal::U64(v)) => {
                self.sizey = Some(u32::try_from(*v).map_err(|_| "sizey out of range")?);
            }
            ("offsetx", FieldVal::U64(v)) => {
                self.offsetx = Some(u32::try_from(*v).map_err(|_| "offsetx out of range")?);
            }
            ("offsety", FieldVal::U64(v)) => {
                self.offsety = Some(u32::try_from(*v).map_err(|_| "offsety out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

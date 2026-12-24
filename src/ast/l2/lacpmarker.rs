//! IEEE 802.3ad Link Aggregation Marker Protocol (`lacpmarker`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1AX / 802.3ad. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.3ad Link Aggregation Marker Protocol (`lacpmarker`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LacpmarkerSpec<'a> {
    /// Marker protocol version (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// TLV type (1=Marker Info, 2=Marker Response) (`tlvtype`, range/enum: `info|response|u8`).
    pub tlvtype: Option<&'a str>,
    /// Requester port number (`reqport`, range/enum: `0..=65535`).
    pub reqport: Option<u16>,
    /// Requester system MAC address (`reqsys`, range/enum: `MAC`).
    pub reqsys: Option<&'a str>,
    /// Requester transaction ID (`reqtxid`, range/enum: `0..=4294967295`).
    pub reqtxid: Option<u32>,
    /// Requester pad (0 per standard) (`pad`, range/enum: `0..=65535`).
    pub pad: Option<u16>,
    /// Terminator TLV type (0) (`termtype`, range/enum: `0..=255`).
    pub termtype: Option<u8>,
    /// Terminator TLV length (0) (`termlen`, range/enum: `0..=255`).
    pub termlen: Option<u8>,
    /// Trailing reserved zero byte count (`reservedlen`, range/enum: `0..=90`).
    pub reservedlen: Option<u8>,
    /// Slow Protocols subtype (0x02) (`subtype`, range/enum: `2..=2`).
    pub subtype: Option<u8>,
}

impl<'a> LacpmarkerSpec<'a> {
    /// Applies a single parsed `lacpmarker` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("tlvtype", FieldVal::Str(v)) => self.tlvtype = Some(*v),
            ("reqport", FieldVal::U64(v)) => {
                self.reqport = Some(u16::try_from(*v).map_err(|_| "reqport out of range")?)
            }
            ("reqsys", FieldVal::Str(v)) => self.reqsys = Some(*v),
            ("reqtxid", FieldVal::U64(v)) => {
                self.reqtxid = Some(u32::try_from(*v).map_err(|_| "reqtxid out of range")?)
            }
            ("pad", FieldVal::U64(v)) => {
                self.pad = Some(u16::try_from(*v).map_err(|_| "pad out of range")?)
            }
            ("termtype", FieldVal::U64(v)) => {
                self.termtype = Some(u8::try_from(*v).map_err(|_| "termtype out of range")?)
            }
            ("termlen", FieldVal::U64(v)) => {
                self.termlen = Some(u8::try_from(*v).map_err(|_| "termlen out of range")?)
            }
            ("reservedlen", FieldVal::U64(v)) => {
                self.reservedlen = Some(u8::try_from(*v).map_err(|_| "reservedlen out of range")?)
            }
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

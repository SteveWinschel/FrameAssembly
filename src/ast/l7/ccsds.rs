//! CCSDS Space Packet Protocol (`ccsds`) Abstract Syntax Tree definitions.
//!
//! Standard: CCSDS 133.0-B-2 Space Packet Protocol. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// CCSDS Space Packet Protocol (`ccsds`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CcsdsSpec {
    /// 3-bit packet version number (0) (`version`, range/enum: `0..7`).
    pub version: Option<u8>,
    /// 0=Telemetry, 1=Telecommand (`pkttype`, range/enum: `0..1`).
    pub pkttype: Option<u8>,
    /// Secondary header present flag (`sechdrflag`, range/enum: `bool`).
    pub sechdrflag: Option<bool>,
    /// 11-bit Application Process ID (`apid`, range/enum: `0..2047`).
    pub apid: Option<u16>,
    /// 3=unsegmented (`seqflags`, range/enum: `0..3`).
    pub seqflags: Option<u8>,
    /// 14-bit packet sequence count (`seqcount`, range/enum: `0..16383`).
    pub seqcount: Option<u16>,
    /// Data field length minus 1 (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u16>,
    /// Space packet user data (`body`, range/enum: `1..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CcsdsSpec {
    /// Applies a single parsed `ccsds` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("sechdrflag", FieldVal::Bool(v)) => self.sechdrflag = Some(*v),
            ("sechdrflag", FieldVal::Flag) => self.sechdrflag = Some(true),
            ("apid", FieldVal::U64(v)) => {
                self.apid = Some(u16::try_from(*v).map_err(|_| "apid out of range")?);
            }
            ("seqflags", FieldVal::U64(v)) => {
                self.seqflags = Some(u8::try_from(*v).map_err(|_| "seqflags out of range")?);
            }
            ("seqcount", FieldVal::U64(v)) => {
                self.seqcount = Some(u16::try_from(*v).map_err(|_| "seqcount out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! CORBA Unreliable Multicast GIOP (MIOP) (`miop`) Abstract Syntax Tree definitions.
//!
//! Standard: OMG CORBA Unreliable Multicast Inter-ORB Protocol (MIOP / UMIOP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// CORBA Unreliable Multicast GIOP (MIOP) (`miop`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MiopSpec<'a> {
    /// MIOP version byte (0x10 = v1.0) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Packet flags (bit0=LE, bit1=stop) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Packet index within collection (`pktnum`, range/enum: `0..4294967295`).
    pub pktnum: Option<u32>,
    /// Total packets in collection (`numpkts`, range/enum: `1..4294967295`).
    pub numpkts: Option<u32>,
    /// Unique collection ID (`uniqueid`, range/enum: `1..252 bytes`).
    pub uniqueid: Option<&'a str>,
}

impl<'a> MiopSpec<'a> {
    /// Applies a single parsed `miop` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("pktnum", FieldVal::U64(v)) => {
                self.pktnum = Some(u32::try_from(*v).map_err(|_| "pktnum out of range")?);
            }
            ("numpkts", FieldVal::U64(v)) => {
                self.numpkts = Some(u32::try_from(*v).map_err(|_| "numpkts out of range")?);
            }
            ("uniqueid", FieldVal::Str(v)) => self.uniqueid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

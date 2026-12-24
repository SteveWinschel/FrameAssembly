//! Neighborhood Watch Protocol (`nwp`) Abstract Syntax Tree definitions.
//!
//! Standard: Neighborhood Watch Protocol (EtherType 0xC0DF, Wireshark packet-nwp.c). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Neighborhood Watch Protocol (`nwp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NwpSpec<'a> {
    /// NWP header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// NWP message type (1=Announce, 2=NeighborList) (`msgtype`, range/enum: `1..2`).
    pub msgtype: Option<u8>,
    /// Number of host IDs in message (`hidcount`, range/enum: `0..255`).
    pub hidcount: Option<u8>,
    /// Hardware address byte length (`haddrlen`, range/enum: `0..255`).
    pub haddrlen: Option<u8>,
    /// Host identifier string (`hid`, range/enum: `0..64 bytes`).
    pub hid: Option<&'a str>,
    /// Hardware address bytes (`haddr`, range/enum: `0..16 bytes`).
    pub haddr: Option<Vec<u8>>,
}

impl<'a> NwpSpec<'a> {
    /// Applies a single parsed `nwp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("hidcount", FieldVal::U64(v)) => {
                self.hidcount = Some(u8::try_from(*v).map_err(|_| "hidcount out of range")?);
            }
            ("haddrlen", FieldVal::U64(v)) => {
                self.haddrlen = Some(u8::try_from(*v).map_err(|_| "haddrlen out of range")?);
            }
            ("hid", FieldVal::Str(v)) => self.hid = Some(*v),
            ("haddr", FieldVal::Bytes(v)) => self.haddr = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Plan 9 IL Transport Protocol (`il`) Abstract Syntax Tree definitions.
//!
//! Standard: Presotto & Winterbottom, Plan 9 IL (IANA 40). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Plan 9 IL Transport Protocol (`il`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IlSpec {
    /// IL checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// IL message type (0=Sync, 1=Data, 2=DataQuery, 3=Ack, 4=Query, 5=State, 6=Close) (`iltype`, range/enum: `0..6`).
    pub iltype: Option<u8>,
    /// Special/flags byte (`special`, range/enum: `0..255`).
    pub special: Option<u8>,
    /// Source port (`ilsrc`, range/enum: `0..65535`).
    pub ilsrc: Option<u16>,
    /// Destination port (17008=9fs) (`ildst`, range/enum: `0..65535`).
    pub ildst: Option<u16>,
    /// Packet ID / sequence number (`ilid`, range/enum: `0..4294967295`).
    pub ilid: Option<u32>,
    /// Acknowledged packet ID (`ilack`, range/enum: `0..4294967295`).
    pub ilack: Option<u32>,
}

impl<'a> IlSpec {
    /// Applies a single parsed `il` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("iltype", FieldVal::U64(v)) => {
                self.iltype = Some(u8::try_from(*v).map_err(|_| "iltype out of range")?);
            }
            ("special", FieldVal::U64(v)) => {
                self.special = Some(u8::try_from(*v).map_err(|_| "special out of range")?);
            }
            ("ilsrc", FieldVal::U64(v)) => {
                self.ilsrc = Some(u16::try_from(*v).map_err(|_| "ilsrc out of range")?);
            }
            ("ildst", FieldVal::U64(v)) => {
                self.ildst = Some(u16::try_from(*v).map_err(|_| "ildst out of range")?);
            }
            ("ilid", FieldVal::U64(v)) => {
                self.ilid = Some(u32::try_from(*v).map_err(|_| "ilid out of range")?);
            }
            ("ilack", FieldVal::U64(v)) => {
                self.ilack = Some(u32::try_from(*v).map_err(|_| "ilack out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

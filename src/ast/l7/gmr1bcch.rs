//! GMR-1 Satellite BCCH (via GSMTAP) (`gmr1bcch`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI TS 101 376-4-8. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// GMR-1 Satellite BCCH (via GSMTAP) (`gmr1bcch`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gmr1bcchSpec {
    /// TDMA timeslot (`timeslot`, range/enum: `0..7`).
    pub timeslot: Option<u8>,
    /// ARFCN channel (`arfcn`, range/enum: `0..16383`).
    pub arfcn: Option<u16>,
    /// GSMTAP sub-type (`subtype`, range/enum: `0..255`).
    pub subtype: Option<u8>,
    /// Radio frame number (`framenum`, range/enum: `0..4294967295`).
    pub framenum: Option<u32>,
    /// Encapsulated L2/L3 radio payload (`rawhex`, range/enum: `0..1400B`).
    pub rawhex: Option<Vec<u8>>,
}

impl<'a> Gmr1bcchSpec {
    /// Applies a single parsed `gmr1bcch` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("timeslot", FieldVal::U64(v)) => {
                self.timeslot = Some(u8::try_from(*v).map_err(|_| "timeslot out of range")?);
            }
            ("arfcn", FieldVal::U64(v)) => {
                self.arfcn = Some(u16::try_from(*v).map_err(|_| "arfcn out of range")?);
            }
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("framenum", FieldVal::U64(v)) => {
                self.framenum = Some(u32::try_from(*v).map_err(|_| "framenum out of range")?);
            }
            ("rawhex", FieldVal::Bytes(v)) => self.rawhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

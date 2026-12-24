//! IEC 60870-5-103 (`iec103`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 60870-5-103 Protection Equipment Companion Standard (FT1.2 over TCP). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// IEC 60870-5-103 (`iec103`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iec103Spec {
    /// FT1.2 link control field (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// Data link address (`linkaddr`, range/enum: `0..255`).
    pub linkaddr: Option<u8>,
    /// ASDU Type ID (7=General Interrogation) (`typeid`, range/enum: `1..255`).
    pub typeid: Option<u8>,
    /// Variable Structure Qualifier (`vsq`, range/enum: `0..255`).
    pub vsq: Option<u8>,
    /// Cause of Transmission (9=GI) (`cot`, range/enum: `0..255`).
    pub cot: Option<u8>,
    /// ASDU Common Address (`asduaddr`, range/enum: `0..255`).
    pub asduaddr: Option<u8>,
    /// Function Type (255=GLB) (`functype`, range/enum: `0..255`).
    pub functype: Option<u8>,
    /// Information Number (`infonum`, range/enum: `0..255`).
    pub infonum: Option<u8>,
    /// Scan Number (`scn`, range/enum: `0..255`).
    pub scn: Option<u8>,
}

impl<'a> Iec103Spec {
    /// Applies a single parsed `iec103` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("linkaddr", FieldVal::U64(v)) => {
                self.linkaddr = Some(u8::try_from(*v).map_err(|_| "linkaddr out of range")?);
            }
            ("typeid", FieldVal::U64(v)) => {
                self.typeid = Some(u8::try_from(*v).map_err(|_| "typeid out of range")?);
            }
            ("vsq", FieldVal::U64(v)) => {
                self.vsq = Some(u8::try_from(*v).map_err(|_| "vsq out of range")?);
            }
            ("cot", FieldVal::U64(v)) => {
                self.cot = Some(u8::try_from(*v).map_err(|_| "cot out of range")?);
            }
            ("asduaddr", FieldVal::U64(v)) => {
                self.asduaddr = Some(u8::try_from(*v).map_err(|_| "asduaddr out of range")?);
            }
            ("functype", FieldVal::U64(v)) => {
                self.functype = Some(u8::try_from(*v).map_err(|_| "functype out of range")?);
            }
            ("infonum", FieldVal::U64(v)) => {
                self.infonum = Some(u8::try_from(*v).map_err(|_| "infonum out of range")?);
            }
            ("scn", FieldVal::U64(v)) => {
                self.scn = Some(u8::try_from(*v).map_err(|_| "scn out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

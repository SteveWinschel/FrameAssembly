//! IEC 60870-5-101 (`iec101`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 60870-5-101 Telecontrol Protocol (FT1.2 over TCP). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// IEC 60870-5-101 (`iec101`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iec101Spec {
    /// FT1.2 link control field (0x49 = PRM=1, func=9) (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// Data link station address (`linkaddr`, range/enum: `0..65535`).
    pub linkaddr: Option<u16>,
    /// ASDU Type ID (100=C_IC_NA_1 Interrogation) (`typeid`, range/enum: `1..255`).
    pub typeid: Option<u8>,
    /// Variable Structure Qualifier (`vsq`, range/enum: `0..255`).
    pub vsq: Option<u8>,
    /// Cause of Transmission (6=Activation) (`cot`, range/enum: `0..65535`).
    pub cot: Option<u16>,
    /// ASDU Common Address (`commonaddr`, range/enum: `0..65535`).
    pub commonaddr: Option<u16>,
    /// Information Object Address (`ioa`, range/enum: `0..16777215`).
    pub ioa: Option<u32>,
    /// Qualifier of Interrogation (20=Station) (`qoi`, range/enum: `0..255`).
    pub qoi: Option<u8>,
}

impl<'a> Iec101Spec {
    /// Applies a single parsed `iec101` modifier onto this specification.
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
                self.linkaddr = Some(u16::try_from(*v).map_err(|_| "linkaddr out of range")?);
            }
            ("typeid", FieldVal::U64(v)) => {
                self.typeid = Some(u8::try_from(*v).map_err(|_| "typeid out of range")?);
            }
            ("vsq", FieldVal::U64(v)) => {
                self.vsq = Some(u8::try_from(*v).map_err(|_| "vsq out of range")?);
            }
            ("cot", FieldVal::U64(v)) => {
                self.cot = Some(u16::try_from(*v).map_err(|_| "cot out of range")?);
            }
            ("commonaddr", FieldVal::U64(v)) => {
                self.commonaddr = Some(u16::try_from(*v).map_err(|_| "commonaddr out of range")?);
            }
            ("ioa", FieldVal::U64(v)) => {
                self.ioa = Some(u32::try_from(*v).map_err(|_| "ioa out of range")?);
            }
            ("qoi", FieldVal::U64(v)) => {
                self.qoi = Some(u8::try_from(*v).map_err(|_| "qoi out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

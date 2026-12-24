//! LAPB over Ethernet (0x6000) (`lapbether`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux LAPBETHER / X.25 LAPB (EtherType 0x6000). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// LAPB over Ethernet (0x6000) (`lapbether`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LapbetherSpec {
    /// LAPB frame length (LE) (`lapblen`, range/enum: `2..65535`).
    pub lapblen: Option<u16>,
    /// LAPB address field (0x01/0x03) (`addr`, range/enum: `0..255`).
    pub addr: Option<u8>,
    /// LAPB control field (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// LAPB payload bytes (`lapbdata`, range/enum: `bytes`).
    pub lapbdata: Option<Vec<u8>>,
}

impl<'a> LapbetherSpec {
    /// Applies a single parsed `lapbether` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("lapblen", FieldVal::U64(v)) => {
                self.lapblen = Some(u16::try_from(*v).map_err(|_| "lapblen out of range")?);
            }
            ("addr", FieldVal::U64(v)) => {
                self.addr = Some(u8::try_from(*v).map_err(|_| "addr out of range")?);
            }
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("lapbdata", FieldVal::Bytes(v)) => self.lapbdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

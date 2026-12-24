//! MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`) Abstract Syntax Tree definitions.
//!
//! Standard: MIT Roofnet (EtherType 0x0641). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoofnetSpec {
    /// Roofnet version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Message type (`rtype`, range/enum: `0..255`).
    pub rtype: Option<u8>,
    /// Number of link entries (`nlinks`, range/enum: `0..255`).
    pub nlinks: Option<u8>,
    /// Next entry index (`nextent`, range/enum: `0..255`).
    pub nextent: Option<u8>,
    /// Data length (`rlen`, range/enum: `0..65535`).
    pub rlen: Option<u16>,
}

impl<'a> RoofnetSpec {
    /// Applies a single parsed `roofnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("rtype", FieldVal::U64(v)) => {
                self.rtype = Some(u8::try_from(*v).map_err(|_| "rtype out of range")?);
            }
            ("nlinks", FieldVal::U64(v)) => {
                self.nlinks = Some(u8::try_from(*v).map_err(|_| "nlinks out of range")?);
            }
            ("nextent", FieldVal::U64(v)) => {
                self.nextent = Some(u8::try_from(*v).map_err(|_| "nextent out of range")?);
            }
            ("rlen", FieldVal::U64(v)) => {
                self.rlen = Some(u16::try_from(*v).map_err(|_| "rlen out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

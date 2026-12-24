//! MPLS-TP Fault Management (RFC 6427 FM) (`mplstpfm`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6427 (GAL Label 13 + G-ACh 0x0058). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS-TP Fault Management (RFC 6427 FM) (`mplstpfm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplstpfmSpec {
    /// FM version (1) (`ver`, range/enum: `0..15`).
    pub ver: Option<u8>,
    /// FM message type (1=AIS, 2=LDI, 3=LKR, 4=CSF) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// FM flags (`fmflags`, range/enum: `0..255`).
    pub fmflags: Option<u8>,
    /// Refresh timer in seconds (`refreshtimer`, range/enum: `0..255`).
    pub refreshtimer: Option<u8>,
}

impl<'a> MplstpfmSpec {
    /// Applies a single parsed `mplstpfm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("fmflags", FieldVal::U64(v)) => {
                self.fmflags = Some(u8::try_from(*v).map_err(|_| "fmflags out of range")?);
            }
            ("refreshtimer", FieldVal::U64(v)) => {
                self.refreshtimer =
                    Some(u8::try_from(*v).map_err(|_| "refreshtimer out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

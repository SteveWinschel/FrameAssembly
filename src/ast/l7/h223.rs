//! ITU-T H.223 Multiplex (`h223`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation H.223 (Annex A/B). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ITU-T H.223 Multiplex (`h223`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H223Spec {
    /// MUX-PDU sync flag (0xE14D Annex B) (`syncflag`, range/enum: `0..65535`).
    pub syncflag: Option<u16>,
    /// Multiplex Code (MC) index (`mc`, range/enum: `0..15`).
    pub mc: Option<u8>,
    /// Multiplex Payload Length (MPL) (`mpl`, range/enum: `0..255`).
    pub mpl: Option<u8>,
    /// H.223 virtual circuit index (`vc`, range/enum: `0..65535`).
    pub vc: Option<u16>,
    /// Optional AL2 sequence number (`al2seq`, range/enum: `0..255`).
    pub al2seq: Option<u8>,
}

impl<'a> H223Spec {
    /// Applies a single parsed `h223` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("syncflag", FieldVal::U64(v)) => {
                self.syncflag = Some(u16::try_from(*v).map_err(|_| "syncflag out of range")?);
            }
            ("mc", FieldVal::U64(v)) => {
                self.mc = Some(u8::try_from(*v).map_err(|_| "mc out of range")?);
            }
            ("mpl", FieldVal::U64(v)) => {
                self.mpl = Some(u8::try_from(*v).map_err(|_| "mpl out of range")?);
            }
            ("vc", FieldVal::U64(v)) => {
                self.vc = Some(u16::try_from(*v).map_err(|_| "vc out of range")?);
            }
            ("al2seq", FieldVal::U64(v)) => {
                self.al2seq = Some(u8::try_from(*v).map_err(|_| "al2seq out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

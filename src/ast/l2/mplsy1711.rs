//! MPLS ITU-T Y.1711 OAM (`mplsy1711`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Y.1711 (MPLS OAM Alert Label 14, 44-byte payload). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS ITU-T Y.1711 OAM (`mplsy1711`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mplsy1711Spec {
    /// Y.1711 function type (1=CV, 2=FFD, 3=FDI, 4=BDI) (`func`, range/enum: `1..7`).
    pub func: Option<u8>,
    /// TTSI field (`ttsitype`, range/enum: `0..255`).
    pub ttsitype: Option<u8>,
    /// Defect type (`defect`, range/enum: `0..65535`).
    pub defect: Option<u16>,
}

impl<'a> Mplsy1711Spec {
    /// Applies a single parsed `mplsy1711` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("func", FieldVal::U64(v)) => {
                self.func = Some(u8::try_from(*v).map_err(|_| "func out of range")?);
            }
            ("ttsitype", FieldVal::U64(v)) => {
                self.ttsitype = Some(u8::try_from(*v).map_err(|_| "ttsitype out of range")?);
            }
            ("defect", FieldVal::U64(v)) => {
                self.defect = Some(u16::try_from(*v).map_err(|_| "defect out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

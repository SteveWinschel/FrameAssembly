//! ISO 8823 / X.226 OSI Presentation (`osipres`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO/IEC 8823 / ITU-T X.226. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ISO 8823 / X.226 OSI Presentation (`osipres`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsipresSpec<'a> {
    /// COTP source reference (`srcref`, range/enum: `0..65535`).
    pub srcref: Option<u16>,
    /// COTP destination reference (`dstref`, range/enum: `0..65535`).
    pub dstref: Option<u16>,
    /// COTP TPDU size exponent (10=1024B) (`tpdusize`, range/enum: `7..13`).
    pub tpdusize: Option<u8>,
    /// Calling TSAP selector (`srctsap`, range/enum: `0..32B`).
    pub srctsap: Option<Vec<u8>>,
    /// Called TSAP selector (`dsttsap`, range/enum: `0..32B`).
    pub dsttsap: Option<Vec<u8>>,
    /// ISO 8327-1 Session SPDU type (CN=13, AC=14, DT=1) (`spdu`, range/enum: `1..255`).
    pub spdu: Option<u8>,
    /// ACSE application context OID (`appctx`, range/enum: `OID`).
    pub appctx: Option<&'a str>,
    /// Presentation abstract syntax OID (`abssyn`, range/enum: `OID`).
    pub abssyn: Option<&'a str>,
    /// BER-encoded application PDU (`apduhex`, range/enum: `0..1400B`).
    pub apduhex: Option<Vec<u8>>,
}

impl<'a> OsipresSpec<'a> {
    /// Applies a single parsed `osipres` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("srcref", FieldVal::U64(v)) => {
                self.srcref = Some(u16::try_from(*v).map_err(|_| "srcref out of range")?);
            }
            ("dstref", FieldVal::U64(v)) => {
                self.dstref = Some(u16::try_from(*v).map_err(|_| "dstref out of range")?);
            }
            ("tpdusize", FieldVal::U64(v)) => {
                self.tpdusize = Some(u8::try_from(*v).map_err(|_| "tpdusize out of range")?);
            }
            ("srctsap", FieldVal::Bytes(v)) => self.srctsap = Some(v.clone()),
            ("dsttsap", FieldVal::Bytes(v)) => self.dsttsap = Some(v.clone()),
            ("spdu", FieldVal::U64(v)) => {
                self.spdu = Some(u8::try_from(*v).map_err(|_| "spdu out of range")?);
            }
            ("appctx", FieldVal::Str(v)) => self.appctx = Some(*v),
            ("abssyn", FieldVal::Str(v)) => self.abssyn = Some(*v),
            ("apduhex", FieldVal::Bytes(v)) => self.apduhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

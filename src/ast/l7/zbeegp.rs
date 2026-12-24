//! ZigBee Green Power (ZGP) (`zbeegp`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee Green Power Spec 1.1.2. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZigBee Green Power (ZGP) (`zbeegp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZbeegpSpec {
    /// Green Power NWK Frame Control (`gpfcf`, range/enum: `0..255`).
    pub gpfcf: Option<u8>,
    /// GPD 32-bit Source ID (`srcid`, range/enum: `0..4294967295`).
    pub srcid: Option<u32>,
    /// GPD Command ID (0x20=Off/Report) (`gpcmd`, range/enum: `0..255`).
    pub gpcmd: Option<u8>,
    /// GPD payload (`gpdata`, range/enum: `0..90B`).
    pub gpdata: Option<Vec<u8>>,
}

impl<'a> ZbeegpSpec {
    /// Applies a single parsed `zbeegp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("gpfcf", FieldVal::U64(v)) => {
                self.gpfcf = Some(u8::try_from(*v).map_err(|_| "gpfcf out of range")?);
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u32::try_from(*v).map_err(|_| "srcid out of range")?);
            }
            ("gpcmd", FieldVal::U64(v)) => {
                self.gpcmd = Some(u8::try_from(*v).map_err(|_| "gpcmd out of range")?);
            }
            ("gpdata", FieldVal::Bytes(v)) => self.gpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

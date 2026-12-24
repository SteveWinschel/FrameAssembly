//! PPP Vendor-Specific Network Protocol (`vsnp`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP2 X.S0011 / RFC 3772. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Vendor-Specific Network Protocol (`vsnp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VsnpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// PDN ID byte (`pdnid`, range/enum: `0..255`).
    pub pdnid: Option<u8>,
    /// Vendor-specific network payload (`vsnpdata`, range/enum: `0..1470B`).
    pub vsnpdata: Option<Vec<u8>>,
}

impl<'a> VsnpSpec {
    /// Applies a single parsed `vsnp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("pdnid", FieldVal::U64(v)) => {
                self.pdnid = Some(u8::try_from(*v).map_err(|_| "pdnid out of range")?);
            }
            ("vsnpdata", FieldVal::Bytes(v)) => self.vsnpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

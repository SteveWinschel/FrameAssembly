//! PPP Bridging Control Protocol Bridged PDU (`bcpbpdu`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3518. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Bridging Control Protocol Bridged PDU (`bcpbpdu`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BcpbpduSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// BCP flags (F, LP, LB, Z, Pad) (`bcpflags`, range/enum: `0..255`).
    pub bcpflags: Option<u8>,
    /// MAC Type (IEEE 802.3=1) (`mactype`, range/enum: `0..255`).
    pub mactype: Option<u8>,
    /// Encapsulated bridged Ethernet frame (`innerhex`, range/enum: `14..1480B`).
    pub innerhex: Option<Vec<u8>>,
}

impl<'a> BcpbpduSpec {
    /// Applies a single parsed `bcpbpdu` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("bcpflags", FieldVal::U64(v)) => {
                self.bcpflags = Some(u8::try_from(*v).map_err(|_| "bcpflags out of range")?);
            }
            ("mactype", FieldVal::U64(v)) => {
                self.mactype = Some(u8::try_from(*v).map_err(|_| "mactype out of range")?);
            }
            ("innerhex", FieldVal::Bytes(v)) => self.innerhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! O-RAN Fronthaul CUS-Plane (eCPRI) (`oranfhcus`) Abstract Syntax Tree definitions.
//!
//! Standard: O-RAN.WG4.CUS.0 (over eCPRI EtherType 0xAEFE). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// O-RAN Fronthaul CUS-Plane (eCPRI) (`oranfhcus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OranfhcusSpec {
    /// eCPRI message type (0=U-plane, 2=C-plane) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// eAxC ID (`eaxc`, range/enum: `0..65535`).
    pub eaxc: Option<u16>,
    /// Radio frame ID (`frameid`, range/enum: `0..255`).
    pub frameid: Option<u8>,
}

impl<'a> OranfhcusSpec {
    /// Applies a single parsed `oranfhcus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("eaxc", FieldVal::U64(v)) => {
                self.eaxc = Some(u16::try_from(*v).map_err(|_| "eaxc out of range")?);
            }
            ("frameid", FieldVal::U64(v)) => {
                self.frameid = Some(u8::try_from(*v).map_err(|_| "frameid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

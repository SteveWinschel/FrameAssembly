//! Multicast Source Notification of Interest Protocol (`msnip`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ietf-magma-msnip (IGMP message type 0x23). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Multicast Source Notification of Interest Protocol (`msnip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsnipSpec {
    /// MSNIP message type (0x23=Holdtime) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
}

impl<'a> MsnipSpec {
    /// Applies a single parsed `msnip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

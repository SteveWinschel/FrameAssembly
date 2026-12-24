//! IEEE 802.2 SNAP Frame (RFC 1042) (`snap`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.2 SNAP / RFC 1042 (DSAP/SSAP=0xAA, Ctrl=0x03). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.2 SNAP Frame (RFC 1042) (`snap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapSpec {
    /// 3-byte Organizationally Unique Identifier (`oui`, range/enum: `3bytes`).
    pub oui: Option<Vec<u8>>,
    /// 2-byte Protocol Identifier (EtherType) (`pid`, range/enum: `0..65535`).
    pub pid: Option<u16>,
    /// Encapsulated SNAP payload bytes (`snapdata`, range/enum: `bytes`).
    pub snapdata: Option<Vec<u8>>,
}

impl<'a> SnapSpec {
    /// Applies a single parsed `snap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("oui", FieldVal::Bytes(v)) => self.oui = Some(v.clone()),
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u16::try_from(*v).map_err(|_| "pid out of range")?);
            }
            ("snapdata", FieldVal::Bytes(v)) => self.snapdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

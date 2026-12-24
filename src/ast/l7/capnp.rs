//! Cap'n Proto Stream Framing (`capnp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cap'n Proto Serialization Encoding (<https://capnproto.org/encoding.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Cap'n Proto Stream Framing (`capnp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapnpSpec {
    /// Number of segments (wire stores segcount-1 LE) (`segcount`, range/enum: `1..=64`).
    pub segcount: Option<u32>,
    /// Segment 0 word count (8-byte words) (`seg0words`, range/enum: `1..=1024`).
    pub seg0words: Option<u32>,
    /// Cap'n Proto segment payload bytes (`body`, range/enum: `8..8192 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CapnpSpec {
    /// Applies a single parsed `capnp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("segcount", FieldVal::U64(v)) => {
                self.segcount = Some(u32::try_from(*v).map_err(|_| "segcount out of range")?);
            }
            ("seg0words", FieldVal::U64(v)) => {
                self.seg0words = Some(u32::try_from(*v).map_err(|_| "seg0words out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Raw IPv4/IPv6 Experimental Payload Fallback (`rawip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3692 (IP protocol 253 Experimental/Testing). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Raw IPv4/IPv6 Experimental Payload Fallback (`rawip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawipSpec {
    /// IPv4 Protocol / IPv6 Next Header number (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
}

impl<'a> RawipSpec {
    /// Applies a single parsed `rawip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

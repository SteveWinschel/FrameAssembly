//! DTN Asynchronous Management Protocol (`amp`) Abstract Syntax Tree definitions.
//!
//! Standard: CCSDS/IETF DTN Asynchronous Management Protocol (UDP 4557). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DTN Asynchronous Management Protocol (`amp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AmpSpec {
    /// AMP message header byte (`msgheader`, range/enum: `0..255`).
    pub msgheader: Option<u8>,
    /// 0=RegisterAgent, 1=ReportSet, 2=PerformControl (`msgtype`, range/enum: `0..3`).
    pub msgtype: Option<u8>,
    /// CBOR-encoded AMP message payload (`cborbody`, range/enum: `0..1400B`).
    pub cborbody: Option<Vec<u8>>,
}

impl<'a> AmpSpec {
    /// Applies a single parsed `amp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgheader", FieldVal::U64(v)) => {
                self.msgheader = Some(u8::try_from(*v).map_err(|_| "msgheader out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("cborbody", FieldVal::Bytes(v)) => self.cborbody = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

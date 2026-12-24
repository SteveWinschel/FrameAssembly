//! Nasdaq MoldUDP (`moldudp`) Abstract Syntax Tree definitions.
//!
//! Standard: Nasdaq MoldUDP Dissemination Specification. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Nasdaq MoldUDP (`moldudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MoldudpSpec<'a> {
    /// 10-byte ASCII session identifier (`session`, range/enum: `10 bytes`).
    pub session: Option<&'a str>,
    /// 32-bit sequence number of first message (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Message count (0=heartbeat, 0xFFFF=end of session) (`count`, range/enum: `0..65535`).
    pub count: Option<u16>,
    /// Single message block bytes (auto-prefixed with 2-byte BE length) (`msgdata`, range/enum: `0..1400 bytes`).
    pub msgdata: Option<Vec<u8>>,
}

impl<'a> MoldudpSpec<'a> {
    /// Applies a single parsed `moldudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("session", FieldVal::Str(v)) => self.session = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u16::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("msgdata", FieldVal::Bytes(v)) => self.msgdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

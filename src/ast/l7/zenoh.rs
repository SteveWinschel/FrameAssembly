//! Eclipse Zenoh v1 Wire Protocol (`zenoh`) Abstract Syntax Tree definitions.
//!
//! Standard: Eclipse Zenoh Protocol Specification (<https://zenoh.io/docs/manual/protocol/>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Eclipse Zenoh v1 Wire Protocol (`zenoh`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZenohSpec<'a> {
    /// Zenoh message ID nibble (4=Frame, 1=Init, 3=Open, 0=Scout) (`msgid`, range/enum: `0..=31`).
    pub msgid: Option<u8>,
    /// Zenoh 3-bit header flags (bits 5-7) (`flags`, range/enum: `0..=7`).
    pub flags: Option<u8>,
    /// Frame sequence number (VLE) (`seqnum`, range/enum: `0..2^32-1`).
    pub seqnum: Option<u32>,
    /// Zenoh peer ID (`zid`, range/enum: `1..16 bytes`).
    pub zid: Option<Vec<u8>>,
    /// 1=Router, 2=Peer, 4=Client (`whatami`, range/enum: `1|2|4`).
    pub whatami: Option<u8>,
    /// Key expression ID (`exprid`, range/enum: `0..2^32-1`).
    pub exprid: Option<u32>,
    /// Key expression string (`keyexpr`, range/enum: `UTF-8`).
    pub keyexpr: Option<&'a str>,
    /// Payload encoding ID (`encoding`, range/enum: `0..=255`).
    pub encoding: Option<u8>,
    /// Serialized payload body (`payloaddata`, range/enum: `0..4096 bytes`).
    pub payloaddata: Option<Vec<u8>>,
}

impl<'a> ZenohSpec<'a> {
    /// Applies a single parsed `zenoh` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u8::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("zid", FieldVal::Bytes(v)) => self.zid = Some(v.clone()),
            ("whatami", FieldVal::U64(v)) => {
                self.whatami = Some(u8::try_from(*v).map_err(|_| "whatami out of range")?);
            }
            ("exprid", FieldVal::U64(v)) => {
                self.exprid = Some(u32::try_from(*v).map_err(|_| "exprid out of range")?);
            }
            ("keyexpr", FieldVal::Str(v)) => self.keyexpr = Some(*v),
            ("encoding", FieldVal::U64(v)) => {
                self.encoding = Some(u8::try_from(*v).map_err(|_| "encoding out of range")?);
            }
            ("payloaddata", FieldVal::Bytes(v)) => self.payloaddata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

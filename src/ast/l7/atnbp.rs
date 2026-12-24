//! AppleTalk Name Binding Protocol (over UDP) (`atnbp`) Abstract Syntax Tree definitions.
//!
//! Standard: Inside AppleTalk 2nd Ed. (NBP over UDP/DDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// AppleTalk Name Binding Protocol (over UDP) (`atnbp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtnbpSpec<'a> {
    /// NBP function (1=BrRq, 2=LkUp, 3=LkUpReply, 4=FwdReq) (`op`, range/enum: `1..4`).
    pub op: Option<u8>,
    /// Tuple count (`count`, range/enum: `1..15`).
    pub count: Option<u8>,
    /// NBP Transaction ID (`tid`, range/enum: `0..255`).
    pub tid: Option<u8>,
    /// AppleTalk network number (`net`, range/enum: `0..65535`).
    pub net: Option<u16>,
    /// AppleTalk node ID (`node`, range/enum: `0..255`).
    pub node: Option<u8>,
    /// DDP socket number (`socket`, range/enum: `0..255`).
    pub socket: Option<u8>,
    /// Entity enumerator (`enumerator`, range/enum: `0..255`).
    pub enumerator: Option<u8>,
    /// NBP object name (`object`, range/enum: `0..31 bytes`).
    pub object: Option<&'a str>,
    /// NBP entity type (`objtype`, range/enum: `0..31 bytes`).
    pub objtype: Option<&'a str>,
    /// NBP zone name (`zone`, range/enum: `0..31 bytes`).
    pub zone: Option<&'a str>,
}

impl<'a> AtnbpSpec<'a> {
    /// Applies a single parsed `atnbp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("op", FieldVal::U64(v)) => {
                self.op = Some(u8::try_from(*v).map_err(|_| "op out of range")?);
            }
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u8::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u8::try_from(*v).map_err(|_| "tid out of range")?);
            }
            ("net", FieldVal::U64(v)) => {
                self.net = Some(u16::try_from(*v).map_err(|_| "net out of range")?);
            }
            ("node", FieldVal::U64(v)) => {
                self.node = Some(u8::try_from(*v).map_err(|_| "node out of range")?);
            }
            ("socket", FieldVal::U64(v)) => {
                self.socket = Some(u8::try_from(*v).map_err(|_| "socket out of range")?);
            }
            ("enumerator", FieldVal::U64(v)) => {
                self.enumerator = Some(u8::try_from(*v).map_err(|_| "enumerator out of range")?);
            }
            ("object", FieldVal::Str(v)) => self.object = Some(*v),
            ("objtype", FieldVal::Str(v)) => self.objtype = Some(*v),
            ("zone", FieldVal::Str(v)) => self.zone = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! BeeGFS NetMessage Protocol (`beegfs`) Abstract Syntax Tree definitions.
//!
//! Standard: BeeGFS Open-Source NetMessage Header (<https://git.beegfs.com/pub/v7>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// BeeGFS NetMessage Protocol (`beegfs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BeegfsSpec {
    /// Total message length LE (`msglen`, range/enum: `16..2^32-1`).
    pub msglen: Option<u32>,
    /// NETMSGTYPE_* code (`msgtype`, range/enum: `1..=65535`).
    pub msgtype: Option<u16>,
    /// Storage/meta target ID (`targetid`, range/enum: `0..=65535`).
    pub targetid: Option<u16>,
    /// Header flags (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// Protocol major (`protomaj`, range/enum: `1..=10`).
    pub protomaj: Option<u8>,
    /// Message sequence (`sequence`, range/enum: `0..2^32-1`).
    pub sequence: Option<u32>,
    /// Serialized BeeGFS payload (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> BeegfsSpec {
    /// Applies a single parsed `beegfs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u32::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("targetid", FieldVal::U64(v)) => {
                self.targetid = Some(u16::try_from(*v).map_err(|_| "targetid out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("protomaj", FieldVal::U64(v)) => {
                self.protomaj = Some(u8::try_from(*v).map_err(|_| "protomaj out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u32::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

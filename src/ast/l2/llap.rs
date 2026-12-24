//! AppleTalk LLAP / EtherTalk Wrapper (0x809B) (`llap`) Abstract Syntax Tree definitions.
//!
//! Standard: Inside AppleTalk / EtherType 0x809B. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// AppleTalk LLAP / EtherTalk Wrapper (0x809B) (`llap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlapSpec {
    /// LLAP destination node ID (`dstnode`, range/enum: `0..255`).
    pub dstnode: Option<u8>,
    /// LLAP source node ID (`srcnode`, range/enum: `0..255`).
    pub srcnode: Option<u8>,
    /// LLAP type (1=Short DDP, 2=Extended DDP) (`llaptype`, range/enum: `0..255`).
    pub llaptype: Option<u8>,
    /// DDP datagram length (`ddplen`, range/enum: `5..600`).
    pub ddplen: Option<u16>,
    /// DDP protocol type (`ddptype`, range/enum: `0..255`).
    pub ddptype: Option<u8>,
}

impl<'a> LlapSpec {
    /// Applies a single parsed `llap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dstnode", FieldVal::U64(v)) => {
                self.dstnode = Some(u8::try_from(*v).map_err(|_| "dstnode out of range")?);
            }
            ("srcnode", FieldVal::U64(v)) => {
                self.srcnode = Some(u8::try_from(*v).map_err(|_| "srcnode out of range")?);
            }
            ("llaptype", FieldVal::U64(v)) => {
                self.llaptype = Some(u8::try_from(*v).map_err(|_| "llaptype out of range")?);
            }
            ("ddplen", FieldVal::U64(v)) => {
                self.ddplen = Some(u16::try_from(*v).map_err(|_| "ddplen out of range")?);
            }
            ("ddptype", FieldVal::U64(v)) => {
                self.ddptype = Some(u8::try_from(*v).map_err(|_| "ddptype out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

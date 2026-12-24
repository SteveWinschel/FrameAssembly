//! RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`) Abstract Syntax Tree definitions.
//!
//! Standard: RTnet RTcfg (EtherType 0x9022). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtcfgSpec {
    /// RTcfg message ID (0=Stage1, 1=NewAnnounce, 2=ReplyAnnounce, 3=Stage2, 4=Ack, 5=Heartbeat) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// RTcfg version nibble (`version`, range/enum: `0..7`).
    pub version: Option<u8>,
    /// RTcfg payload bytes (`rtdata`, range/enum: `bytes`).
    pub rtdata: Option<Vec<u8>>,
}

impl<'a> RtcfgSpec {
    /// Applies a single parsed `rtcfg` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("rtdata", FieldVal::Bytes(v)) => self.rtdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

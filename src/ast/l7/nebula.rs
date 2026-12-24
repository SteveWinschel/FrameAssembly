//! Slack Nebula Overlay Protocol (`nebula`) Abstract Syntax Tree definitions.
//!
//! Standard: Slack Nebula Open-Source Spec (<https://github.com/slackhq/nebula/blob/master/header/header.go>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Slack Nebula Overlay Protocol (`nebula`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NebulaSpec {
    /// Nebula header version (upper nibble) (`nebver`, range/enum: `1..=1`).
    pub nebver: Option<u8>,
    /// 0=handshake, 1=message, 2=recvError, 3=lightHouse, 4=test (`msgtype`, range/enum: `0..=4`).
    pub msgtype: Option<u8>,
    /// Message subtype (`subtype`, range/enum: `0..=255`).
    pub subtype: Option<u8>,
    /// Remote tunnel index (`remoteidx`, range/enum: `0..2^32-1`).
    pub remoteidx: Option<u32>,
    /// Anti-replay message counter (`msgcounter`, range/enum: `0..2^64-1`).
    pub msgcounter: Option<u64>,
    /// Encrypted or handshake payload (`body`, range/enum: `0..1400 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> NebulaSpec {
    /// Applies a single parsed `nebula` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nebver", FieldVal::U64(v)) => {
                self.nebver = Some(u8::try_from(*v).map_err(|_| "nebver out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("remoteidx", FieldVal::U64(v)) => {
                self.remoteidx = Some(u32::try_from(*v).map_err(|_| "remoteidx out of range")?);
            }
            ("msgcounter", FieldVal::U64(v)) => self.msgcounter = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

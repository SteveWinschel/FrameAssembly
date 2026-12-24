//! Fortinet FGCP Cluster HeartBeat (`fgcphb`) Abstract Syntax Tree definitions.
//!
//! Standard: Fortinet FortiGate Cluster Protocol HeartBeat (EtherType 0x8890). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Fortinet FGCP Cluster HeartBeat (`fgcphb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FgcphbSpec<'a> {
    /// FGCP heartbeat magic number (`magic`, range/enum: `0..65535`).
    pub magic: Option<u16>,
    /// HA mode (active-passive/active-active) (`mode`, range/enum: `0..255`).
    pub mode: Option<u8>,
    /// Heartbeat flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// HA cluster group name (32B fixed) (`groupname`, range/enum: `0..32B`).
    pub groupname: Option<&'a str>,
    /// HA cluster group ID (`groupid`, range/enum: `0..65535`).
    pub groupid: Option<u16>,
    /// Remaining heartbeat state payload (`body`, range/enum: `0..128B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> FgcphbSpec<'a> {
    /// Applies a single parsed `fgcphb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("mode", FieldVal::U64(v)) => {
                self.mode = Some(u8::try_from(*v).map_err(|_| "mode out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("groupname", FieldVal::Str(v)) => self.groupname = Some(*v),
            ("groupid", FieldVal::U64(v)) => {
                self.groupid = Some(u16::try_from(*v).map_err(|_| "groupid out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

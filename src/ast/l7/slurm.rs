//! Slurm Workload Manager RPC Header (`slurm`) Abstract Syntax Tree definitions.
//!
//! Standard: Slurm Open-Source Protocol (<https://github.com/SchedMD/slurm/blob/master/src/common/slurm_protocol_pack.c>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Slurm Workload Manager RPC Header (`slurm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlurmSpec {
    /// Slurm protocol version (e.g. 0x2600=23.02) (`version`, range/enum: `0x2000..=0x3000`).
    pub version: Option<u16>,
    /// RPC header flags (`flags`, range/enum: `0..=65535`).
    pub flags: Option<u16>,
    /// Slurm msg_type (1008=REQUEST_PING, 8001=RESPONSE_SLURM_RC) (`msgtype`, range/enum: `1001..=9999`).
    pub msgtype: Option<u16>,
    /// Body length (`bodylen`, range/enum: `0..2^32-1`).
    pub bodylen: Option<u32>,
    /// Packed RPC body (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> SlurmSpec {
    /// Applies a single parsed `slurm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("bodylen", FieldVal::U64(v)) => {
                self.bodylen = Some(u32::try_from(*v).map_err(|_| "bodylen out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

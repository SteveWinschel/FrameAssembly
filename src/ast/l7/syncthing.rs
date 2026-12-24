//! Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) Abstract Syntax Tree definitions.
//!
//! Standard: Syncthing BEP v1 Spec (<https://docs.syncthing.net/specs/bep-v1.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncthingSpec<'a> {
    /// BEP Hello 4-byte magic (`magic`, range/enum: `0x2EA7D90B..=0x2EA7D90B`).
    pub magic: Option<u32>,
    /// Protobuf Hello device_name (`devicename`, range/enum: `0..128 bytes`).
    pub devicename: Option<&'a str>,
    /// client_name (`clientname`, range/enum: `0..64 bytes`).
    pub clientname: Option<&'a str>,
    /// client_version (`clientver`, range/enum: `0..64 bytes`).
    pub clientver: Option<&'a str>,
    /// Raw protobuf Hello override (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> SyncthingSpec<'a> {
    /// Applies a single parsed `syncthing` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("devicename", FieldVal::Str(v)) => self.devicename = Some(*v),
            ("clientname", FieldVal::Str(v)) => self.clientname = Some(*v),
            ("clientver", FieldVal::Str(v)) => self.clientver = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

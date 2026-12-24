//! Monotone Netsync (`netsync`) Abstract Syntax Tree definitions.
//!
//! Standard: Monotone Netsync Wire Protocol (TCP 5253). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Monotone Netsync (`netsync`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetsyncSpec<'a> {
    /// Netsync protocol version byte (`version`, range/enum: `1..10`).
    pub version: Option<u8>,
    /// Netsync command ID (0=hello, 1=bye, 2=anonymous, 3=auth, 4=confirm, ...) (`command`, range/enum: `0..20`).
    pub command: Option<u8>,
    /// Payload size (ULEB128 on wire) (`size`, range/enum: `0..65535`).
    pub size: Option<u32>,
    /// Sync role (read/write/both) (`role`, range/enum: `0..3`).
    pub role: Option<u8>,
    /// Branch pattern collection name (`collection`, range/enum: `0..128 bytes`).
    pub collection: Option<&'a str>,
    /// RSA key name in hello command (`keyname`, range/enum: `0..64 bytes`).
    pub keyname: Option<&'a str>,
    /// Error message string (`errmsg`, range/enum: `0..128 bytes`).
    pub errmsg: Option<&'a str>,
    /// Done refinement tree level (`level`, range/enum: `0..4294967295`).
    pub level: Option<u32>,
    /// Zlib compression flag on data/delta packets (`compressed`, range/enum: `flag`).
    pub compressed: Option<bool>,
    /// Trailing 4-byte packet checksum (`checksum`, range/enum: `0..4294967295`).
    pub checksum: Option<u32>,
}

impl<'a> NetsyncSpec<'a> {
    /// Applies a single parsed `netsync` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("size", FieldVal::U64(v)) => {
                self.size = Some(u32::try_from(*v).map_err(|_| "size out of range")?);
            }
            ("role", FieldVal::U64(v)) => {
                self.role = Some(u8::try_from(*v).map_err(|_| "role out of range")?);
            }
            ("collection", FieldVal::Str(v)) => self.collection = Some(*v),
            ("keyname", FieldVal::Str(v)) => self.keyname = Some(*v),
            ("errmsg", FieldVal::Str(v)) => self.errmsg = Some(*v),
            ("level", FieldVal::U64(v)) => {
                self.level = Some(u32::try_from(*v).map_err(|_| "level out of range")?);
            }
            ("compressed", FieldVal::Bool(v)) => self.compressed = Some(*v),
            ("compressed", FieldVal::Flag) => self.compressed = Some(true),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u32::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

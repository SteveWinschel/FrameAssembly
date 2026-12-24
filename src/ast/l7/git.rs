//! Git Smart Protocol (git://) (`git`) Abstract Syntax Tree definitions.
//!
//! Standard: Git Pack Protocol / pkt-line (IANA TCP 9418). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Git Smart Protocol (git://) (`git`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitSpec<'a> {
    /// Git daemon service name (`service`, range/enum: `git-upload-pack|git-receive-pack|git-upload-archive`).
    pub service: Option<&'a str>,
    /// Repository path argument (`repo`, range/enum: `1..255 ASCII chars`).
    pub repo: Option<&'a str>,
    /// Virtual host parameter after NUL byte (renamed from host to avoid structural keyword) (`targethost`, range/enum: `0..255 ASCII chars`).
    pub targethost: Option<&'a str>,
    /// Protocol version (0/1=legacy, 2=wire v2) (`gitver`, range/enum: `0..=2`).
    pub gitver: Option<u8>,
    /// Arbitrary single pkt-line body override (`pktline`, range/enum: `0..4096 ASCII chars`).
    pub pktline: Option<&'a str>,
    /// Emit 0000 flush-pkt instead of data line (`flush`, range/enum: `true|false`).
    pub flush: Option<bool>,
    /// Emit 0001 delim-pkt (v2) (`delim`, range/enum: `true|false`).
    pub delim: Option<bool>,
    /// Emit 0002 response-end-pkt (v2) (`respend`, range/enum: `true|false`).
    pub respend: Option<bool>,
    /// Optional want/have commit object ID (`oid`, range/enum: `20 or 32 bytes hex`).
    pub oid: Option<Vec<u8>>,
    /// Optional space-separated capability tokens (`caps`, range/enum: `0..255 ASCII chars`).
    pub caps: Option<&'a str>,
}

impl<'a> GitSpec<'a> {
    /// Applies a single parsed `git` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("service", FieldVal::Str(v)) => self.service = Some(*v),
            ("repo", FieldVal::Str(v)) => self.repo = Some(*v),
            ("targethost", FieldVal::Str(v)) => self.targethost = Some(*v),
            ("gitver", FieldVal::U64(v)) => {
                self.gitver = Some(u8::try_from(*v).map_err(|_| "gitver out of range")?)
            }
            ("pktline", FieldVal::Str(v)) => self.pktline = Some(*v),
            ("flush", FieldVal::Bool(v)) => self.flush = Some(*v),
            ("flush", FieldVal::Flag) => self.flush = Some(true),
            ("delim", FieldVal::Bool(v)) => self.delim = Some(*v),
            ("delim", FieldVal::Flag) => self.delim = Some(true),
            ("respend", FieldVal::Bool(v)) => self.respend = Some(*v),
            ("respend", FieldVal::Flag) => self.respend = Some(true),
            ("oid", FieldVal::Bytes(v)) => self.oid = Some(v.clone()),
            ("caps", FieldVal::Str(v)) => self.caps = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

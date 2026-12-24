//! Bazaar Smart Protocol (`bzr`) Abstract Syntax Tree definitions.
//!
//! Standard: Bazaar (bzr) Smart Server Protocol v3 (IANA TCP 4155). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Bazaar Smart Protocol (`bzr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BzrSpec<'a> {
    /// Protocol greeting line before LF (`banner`, range/enum: `1..64 ASCII chars`).
    pub banner: Option<&'a str>,
    /// Bencoded request/response headers dictionary (`headers`, range/enum: `valid bencode dict`).
    pub headers: Option<&'a str>,
    /// Message body part kind (o=structure/one-shot, s=args, b=bytes, e=end) (`bodykind`, range/enum: `o|s|b|e`).
    pub bodykind: Option<&'a str>,
    /// Primary bencoded/length-prefixed request argument (`arg`, range/enum: `0..255 ASCII chars`).
    pub arg: Option<&'a str>,
    /// Optional branch path placed in header dict (`branch`, range/enum: `0..255 ASCII chars`).
    pub branch: Option<&'a str>,
    /// Smart protocol version (`bzrver`, range/enum: `2..=3`).
    pub bzrver: Option<u8>,
    /// Emit response framing instead of request (`isresp`, range/enum: `true|false`).
    pub isresp: Option<bool>,
    /// Optional 'b' byte-stream part length (`bytelen`, range/enum: `0..=65536`).
    pub bytelen: Option<u32>,
    /// Optional raw 'b' byte-stream payload (`bodydata`, range/enum: `0..1024 bytes hex`).
    pub bodydata: Option<Vec<u8>>,
    /// Append trailing 'e' message-end marker (`endmarker`, range/enum: `true|false`).
    pub endmarker: Option<bool>,
}

impl<'a> BzrSpec<'a> {
    /// Applies a single parsed `bzr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("banner", FieldVal::Str(v)) => self.banner = Some(*v),
            ("headers", FieldVal::Str(v)) => self.headers = Some(*v),
            ("bodykind", FieldVal::Str(v)) => self.bodykind = Some(*v),
            ("arg", FieldVal::Str(v)) => self.arg = Some(*v),
            ("branch", FieldVal::Str(v)) => self.branch = Some(*v),
            ("bzrver", FieldVal::U64(v)) => {
                self.bzrver = Some(u8::try_from(*v).map_err(|_| "bzrver out of range")?)
            }
            ("isresp", FieldVal::Bool(v)) => self.isresp = Some(*v),
            ("isresp", FieldVal::Flag) => self.isresp = Some(true),
            ("bytelen", FieldVal::U64(v)) => {
                self.bytelen = Some(u32::try_from(*v).map_err(|_| "bytelen out of range")?)
            }
            ("bodydata", FieldVal::Bytes(v)) => self.bodydata = Some(v.clone()),
            ("endmarker", FieldVal::Bool(v)) => self.endmarker = Some(*v),
            ("endmarker", FieldVal::Flag) => self.endmarker = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

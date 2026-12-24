//! Apache Thrift Binary Protocol (`thrift`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Thrift Binary/Strict Protocol Specification (default TCP 9090). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Apache Thrift Binary Protocol (`thrift`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThriftSpec<'a> {
    /// Message type (1=CALL, 2=REPLY, 3=EXCEPTION, 4=ONEWAY) (`tmsgtype`, range/enum: `1|2|3|4`).
    pub tmsgtype: Option<u8>,
    /// Strict binary protocol version marker (`tversion`, range/enum: `0x8001`).
    pub tversion: Option<u16>,
    /// Thrift RPC method name (`methodname`, range/enum: `utf8`).
    pub methodname: Option<&'a str>,
    /// RPC sequence ID (`tseqid`, range/enum: `0..2147483647`).
    pub tseqid: Option<i32>,
    /// Shortcut for CALL (1) (`call`, range/enum: `bool`).
    pub call: bool,
    /// Shortcut for REPLY (2) (`reply`, range/enum: `bool`).
    pub reply: bool,
    /// Shortcut for EXCEPTION (3) (`exception`, range/enum: `bool`).
    pub exception: bool,
    /// Shortcut for ONEWAY (4) (`oneway`, range/enum: `bool`).
    pub oneway: bool,
    /// Optional first struct field type (0=STOP, 2=BOOL, 8=I32, 10=I64, 11=STRING) (`fieldtype`, range/enum: `0..16`).
    pub fieldtype: Option<u8>,
    /// Optional first struct field ID (`fieldid`, range/enum: `0..65535`).
    pub fieldid: Option<u16>,
    /// String value for optional field (type 11) (`fieldstr`, range/enum: `utf8`).
    pub fieldstr: Option<&'a str>,
    /// I32 value for optional field (type 8) (`fieldi32`, range/enum: `-2147483648..2147483647`).
    pub fieldi32: Option<i32>,
    /// Prepend 4-byte TFramedTransport frame length (`framed`, range/enum: `bool`).
    pub framed: bool,
}

impl<'a> ThriftSpec<'a> {
    /// Applies a single parsed `thrift` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tmsgtype", FieldVal::U64(v)) => {
                self.tmsgtype = Some(u8::try_from(*v).map_err(|_| "tmsgtype out of range")?)
            }
            ("tversion", FieldVal::U64(v)) => {
                self.tversion = Some(u16::try_from(*v).map_err(|_| "tversion out of range")?)
            }
            ("methodname", FieldVal::Str(v)) => self.methodname = Some(*v),
            ("tseqid", FieldVal::I64(v)) => {
                self.tseqid = Some(i32::try_from(*v).map_err(|_| "tseqid out of range")?)
            }
            ("call", FieldVal::Flag) => self.call = true,
            ("reply", FieldVal::Flag) => self.reply = true,
            ("exception", FieldVal::Flag) => self.exception = true,
            ("oneway", FieldVal::Flag) => self.oneway = true,
            ("fieldtype", FieldVal::U64(v)) => {
                self.fieldtype = Some(u8::try_from(*v).map_err(|_| "fieldtype out of range")?)
            }
            ("fieldid", FieldVal::U64(v)) => {
                self.fieldid = Some(u16::try_from(*v).map_err(|_| "fieldid out of range")?)
            }
            ("fieldstr", FieldVal::Str(v)) => self.fieldstr = Some(*v),
            ("fieldi32", FieldVal::I64(v)) => {
                self.fieldi32 = Some(i32::try_from(*v).map_err(|_| "fieldi32 out of range")?)
            }
            ("framed", FieldVal::Flag) => self.framed = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

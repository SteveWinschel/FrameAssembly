//! Apache Dubbo Binary RPC (`dubbo`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Dubbo Protocol Spec (<https://dubbo.apache.org/en/overview/mannual/java-sdk/reference-manual/protocol/dubbo/overview/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apache Dubbo Binary RPC (`dubbo`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DubboSpec {
    /// Dubbo 2-byte magic (`magic`, range/enum: `0xDABB..=0xDABB`).
    pub magic: Option<u16>,
    /// 1=request, 0=response (`reqflag`, range/enum: `true|false`).
    pub reqflag: Option<bool>,
    /// Two-way invocation flag (`twoway`, range/enum: `true|false`).
    pub twoway: Option<bool>,
    /// Event/heartbeat flag (`evflag`, range/enum: `true|false`).
    pub evflag: Option<bool>,
    /// Serialization ID (2=Hessian2, 6=Fastjson) (`serialid`, range/enum: `0..=31`).
    pub serialid: Option<u8>,
    /// Response status (20=OK) (`status`, range/enum: `0..=255`).
    pub status: Option<u8>,
    /// Request ID (`reqid`, range/enum: `0..2^64-1`).
    pub reqid: Option<u64>,
    /// Serialized RPC body (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> DubboSpec {
    /// Applies a single parsed `dubbo` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("reqflag", FieldVal::Bool(v)) => self.reqflag = Some(*v),
            ("reqflag", FieldVal::Flag) => self.reqflag = Some(true),
            ("twoway", FieldVal::Bool(v)) => self.twoway = Some(*v),
            ("twoway", FieldVal::Flag) => self.twoway = Some(true),
            ("evflag", FieldVal::Bool(v)) => self.evflag = Some(*v),
            ("evflag", FieldVal::Flag) => self.evflag = Some(true),
            ("serialid", FieldVal::U64(v)) => {
                self.serialid = Some(u8::try_from(*v).map_err(|_| "serialid out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => self.reqid = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

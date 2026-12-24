//! gNMI (gRPC Network Management Interface) (`gnmi`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenConfig gNMI Spec v0.10 (<https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// gNMI (gRPC Network Management Interface) (`gnmi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GnmiSpec<'a> {
    /// gNMI RPC method name (`rpc`, range/enum: `Capabilities|Get|Set|Subscribe`).
    pub rpc: Option<&'a str>,
    /// OpenConfig YANG path (`path`, range/enum: `ASCII`).
    pub path: Option<&'a str>,
    /// gNMI encoding enum (`encoding`, range/enum: `JSON|BYTES|PROTO|ASCII|JSON_IETF`).
    pub encoding: Option<&'a str>,
    /// Subscribe mode (`submode`, range/enum: `STREAM|ONCE|POLL`).
    pub submode: Option<&'a str>,
    /// Sample interval ns (`interval`, range/enum: `0..2^64-1`).
    pub interval: Option<u64>,
    /// HTTP/2 stream ID (`streamid`, range/enum: `1..2^31-1`).
    pub streamid: Option<u32>,
    /// Length-prefixed protobuf payload (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> GnmiSpec<'a> {
    /// Applies a single parsed `gnmi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rpc", FieldVal::Str(v)) => self.rpc = Some(*v),
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("encoding", FieldVal::Str(v)) => self.encoding = Some(*v),
            ("submode", FieldVal::Str(v)) => self.submode = Some(*v),
            ("interval", FieldVal::U64(v)) => self.interval = Some(*v),
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

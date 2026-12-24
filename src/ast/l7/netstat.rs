//! Network Status (NETSTAT) (`netstat`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 866 / IANA Service Port 15 (<https://www.iana.org/assignments/service-names-port-numbers/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Network Status (NETSTAT) (`netstat`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetstatSpec<'a> {
    /// Full NETSTAT text output (`response`, range/enum: `0..4096 bytes`).
    pub response: Option<&'a str>,
    /// Socket protocol token (`proto`, range/enum: `tcp|udp|raw`).
    pub proto: Option<&'a str>,
    /// Local socket endpoint (`localaddr`, range/enum: `ip:port`).
    pub localaddr: Option<&'a str>,
    /// Remote socket endpoint (`remoteaddr`, range/enum: `ip:port`).
    pub remoteaddr: Option<&'a str>,
    /// TCP state label (`state`, range/enum: `ASCII`).
    pub state: Option<&'a str>,
}

impl<'a> NetstatSpec<'a> {
    /// Applies a single parsed `netstat` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            ("proto", FieldVal::Str(v)) => self.proto = Some(*v),
            ("localaddr", FieldVal::Str(v)) => self.localaddr = Some(*v),
            ("remoteaddr", FieldVal::Str(v)) => self.remoteaddr = Some(*v),
            ("state", FieldVal::Str(v)) => self.state = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

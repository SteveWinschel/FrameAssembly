//! Hessian 2.0 Binary RPC (`hessian`) Abstract Syntax Tree definitions.
//!
//! Standard: Caucho Hessian 2.0 Web Services Protocol (<http://hessian.caucho.com/doc/hessian-ws.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Hessian 2.0 Binary RPC (`hessian`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HessianSpec<'a> {
    /// Hessian major version (`hmajor`, range/enum: `1..=2`).
    pub hmajor: Option<u8>,
    /// Hessian minor version (`hminor`, range/enum: `0..=0`).
    pub hminor: Option<u8>,
    /// C=Call, R=Reply, F=Fault (`op`, range/enum: `C|R|F`).
    pub op: Option<&'a str>,
    /// RPC method name (`method`, range/enum: `ASCII`).
    pub method: Option<&'a str>,
    /// Compact argument count (`argcount`, range/enum: `0..=15`).
    pub argcount: Option<u8>,
    /// HTTP path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> HessianSpec<'a> {
    /// Applies a single parsed `hessian` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hmajor", FieldVal::U64(v)) => {
                self.hmajor = Some(u8::try_from(*v).map_err(|_| "hmajor out of range")?);
            }
            ("hminor", FieldVal::U64(v)) => {
                self.hminor = Some(u8::try_from(*v).map_err(|_| "hminor out of range")?);
            }
            ("op", FieldVal::Str(v)) => self.op = Some(*v),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("argcount", FieldVal::U64(v)) => {
                self.argcount = Some(u8::try_from(*v).map_err(|_| "argcount out of range")?);
            }
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

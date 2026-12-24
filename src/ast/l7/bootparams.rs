//! ONC-RPC Boot Parameters (bootparamd) (`bootparams`) Abstract Syntax Tree definitions.
//!
//! Standard: Sun Diskless Boot / IANA RPC 100026. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ONC-RPC Boot Parameters (bootparamd) (`bootparams`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootparamsSpec {
    /// ONC-RPC transaction identifier (`xid`, range/enum: `4B`).
    pub xid: Option<Vec<u8>>,
    /// Message type (0=CALL, 1=REPLY) (`msgtype`, range/enum: `0..1`).
    pub msgtype: Option<u32>,
    /// ONC-RPC version (always 2 per RFC 5531) (`rpcvers`, range/enum: `2..2`).
    pub rpcvers: Option<u32>,
    /// ONC-RPC program number (`prog`, range/enum: `0..4294967295`).
    pub prog: Option<u32>,
    /// Program version number (`vers`, range/enum: `0..4294967295`).
    pub vers: Option<u32>,
    /// Procedure number (`proc`, range/enum: `0..4294967295`).
    pub proc: Option<u32>,
    /// Credential auth flavor (0=AUTH_NONE, 1=AUTH_SYS) (`credflavor`, range/enum: `0..6`).
    pub credflavor: Option<u32>,
    /// XDR-encoded procedure arguments (`argshex`, range/enum: `0..1400B`).
    pub argshex: Option<Vec<u8>>,
}

impl<'a> BootparamsSpec {
    /// Applies a single parsed `bootparams` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("xid", FieldVal::Bytes(v)) => self.xid = Some(v.clone()),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("rpcvers", FieldVal::U64(v)) => {
                self.rpcvers = Some(u32::try_from(*v).map_err(|_| "rpcvers out of range")?);
            }
            ("prog", FieldVal::U64(v)) => {
                self.prog = Some(u32::try_from(*v).map_err(|_| "prog out of range")?);
            }
            ("vers", FieldVal::U64(v)) => {
                self.vers = Some(u32::try_from(*v).map_err(|_| "vers out of range")?);
            }
            ("proc", FieldVal::U64(v)) => {
                self.proc = Some(u32::try_from(*v).map_err(|_| "proc out of range")?);
            }
            ("credflavor", FieldVal::U64(v)) => {
                self.credflavor = Some(u32::try_from(*v).map_err(|_| "credflavor out of range")?);
            }
            ("argshex", FieldVal::Bytes(v)) => self.argshex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

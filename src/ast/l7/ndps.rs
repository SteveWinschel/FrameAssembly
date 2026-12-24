//! Novell Distributed Print System (NDPS) (`ndps`) Abstract Syntax Tree definitions.
//!
//! Standard: Novell Distributed Print System / ONC RPC (TCP 3014, 3016-3019, 3369). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Novell Distributed Print System (NDPS) (`ndps`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NdpsSpec {
    /// ONC RPC transaction ID (`xid`, range/enum: `0..=4294967295`).
    pub xid: Option<u32>,
    /// Message type (0=CALL, 1=REPLY) (`msgtype`, range/enum: `0..=1`).
    pub msgtype: Option<u32>,
    /// ONC RPC version (2) (`rpcver`, range/enum: `2..=2`).
    pub rpcver: Option<u32>,
    /// NDPS/RPC program number (`program`, range/enum: `0..=4294967295`).
    pub program: Option<u32>,
    /// Program version (`progver`, range/enum: `1..=10`).
    pub progver: Option<u32>,
    /// Procedure number (0=NULL/ping) (`proc`, range/enum: `0..=65535`).
    pub proc: Option<u32>,
    /// RPC record-marking last-fragment flag (0x80000000) (`lastfrag`, range/enum: `true|false`).
    pub lastfrag: Option<bool>,
    /// Optional RPC credential flavor (0=AUTH_NULL) (`credflavor`, range/enum: `0..=6`).
    pub credflavor: Option<u32>,
    /// Optional RPC verifier flavor (0=AUTH_NULL) (`verfflavor`, range/enum: `0..=6`).
    pub verfflavor: Option<u32>,
    /// Optional XDR procedure argument body (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> NdpsSpec {
    /// Applies a single parsed `ndps` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("xid", FieldVal::U64(v)) => {
                self.xid = Some(u32::try_from(*v).map_err(|_| "xid out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("rpcver", FieldVal::U64(v)) => {
                self.rpcver = Some(u32::try_from(*v).map_err(|_| "rpcver out of range")?)
            }
            ("program", FieldVal::U64(v)) => {
                self.program = Some(u32::try_from(*v).map_err(|_| "program out of range")?)
            }
            ("progver", FieldVal::U64(v)) => {
                self.progver = Some(u32::try_from(*v).map_err(|_| "progver out of range")?)
            }
            ("proc", FieldVal::U64(v)) => {
                self.proc = Some(u32::try_from(*v).map_err(|_| "proc out of range")?)
            }
            ("lastfrag", FieldVal::Bool(v)) => self.lastfrag = Some(*v),
            ("lastfrag", FieldVal::Flag) => self.lastfrag = Some(true),
            ("credflavor", FieldVal::U64(v)) => {
                self.credflavor = Some(u32::try_from(*v).map_err(|_| "credflavor out of range")?)
            }
            ("verfflavor", FieldVal::U64(v)) => {
                self.verfflavor = Some(u32::try_from(*v).map_err(|_| "verfflavor out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

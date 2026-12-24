//! Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`) Abstract Syntax Tree definitions.
//!
//! Standard: Juniper ScreenOS NSRP (EtherType 0x8133). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NsrpSpec {
    /// NSRP version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// NSRP message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// HA cluster ID (`clusterid`, range/enum: `0..255`).
    pub clusterid: Option<u8>,
    /// VSD group ID (`vsdgrp`, range/enum: `0..255`).
    pub vsdgrp: Option<u8>,
    /// Member unit ID (`memberid`, range/enum: `0..255`).
    pub memberid: Option<u8>,
    /// Encryption/auth flags (`encflags`, range/enum: `0..255`).
    pub encflags: Option<u8>,
    /// NSRP message length (`nsrplen`, range/enum: `0..65535`).
    pub nsrplen: Option<u16>,
}

impl<'a> NsrpSpec {
    /// Applies a single parsed `nsrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("clusterid", FieldVal::U64(v)) => {
                self.clusterid = Some(u8::try_from(*v).map_err(|_| "clusterid out of range")?);
            }
            ("vsdgrp", FieldVal::U64(v)) => {
                self.vsdgrp = Some(u8::try_from(*v).map_err(|_| "vsdgrp out of range")?);
            }
            ("memberid", FieldVal::U64(v)) => {
                self.memberid = Some(u8::try_from(*v).map_err(|_| "memberid out of range")?);
            }
            ("encflags", FieldVal::U64(v)) => {
                self.encflags = Some(u8::try_from(*v).map_err(|_| "encflags out of range")?);
            }
            ("nsrplen", FieldVal::U64(v)) => {
                self.nsrplen = Some(u16::try_from(*v).map_err(|_| "nsrplen out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

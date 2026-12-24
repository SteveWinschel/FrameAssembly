//! Linux Distributed Lock Manager v3 (`dlm3`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux Kernel DLM v3 (TCP/SCTP 21064). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Linux Distributed Lock Manager v3 (`dlm3`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dlm3Spec {
    /// DLM major version ('dlm3.h.major_version'). (`majorver`, range/enum: `0..=65535`).
    pub majorver: Option<u16>,
    /// DLM minor version ('dlm3.h.minor_version'). (`minorver`, range/enum: `0..=65535`).
    pub minorver: Option<u16>,
    /// Lockspace global ID ('dlm3.h.lockspac'). (`lockspace`, range/enum: `0..=0xffffffff`).
    pub lockspace: Option<u32>,
    /// Sender node ID ('dlm3.h.nodeid'). (`nodeid`, range/enum: `0..=0xffffffff`).
    pub nodeid: Option<u32>,
    /// Command ('1'=MSG, '2'=RCOM, '3'=OPTS, '4'=ACK, 'dlm3.h.cmd'). (`cmd`, range/enum: `1..=4`).
    pub cmd: Option<u8>,
    /// Header padding byte ('dlm3.h.pad'). (`pad`, range/enum: `0..=255`).
    pub pad: Option<u8>,
    /// Message type ('dlm3.m.type'). (`msgtype`, range/enum: `0..=0xffffffff`).
    pub msgtype: Option<u32>,
    /// Receiver node ID ('dlm3.m.nodeid'). (`dstnodeid`, range/enum: `0..=0xffffffff`).
    pub dstnodeid: Option<u32>,
    /// Process ID of lock owner ('dlm3.m.pid'). (`pid`, range/enum: `0..=0xffffffff`).
    pub pid: Option<u32>,
    /// Lock ID on sender ('dlm3.m.lkid'). (`lkid`, range/enum: `0..=0xffffffff`).
    pub lkid: Option<u32>,
    /// Lock ID on receiver ('dlm3.m.remid'). (`remid`, range/enum: `0..=0xffffffff`).
    pub remid: Option<u32>,
    /// Optional DLM command/TLV body bytes. (`body`, range/enum: `bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> Dlm3Spec {
    /// Applies a single parsed `dlm3` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u16::try_from(*v).map_err(|_| "majorver out of range")?)
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u16::try_from(*v).map_err(|_| "minorver out of range")?)
            }
            ("lockspace", FieldVal::U64(v)) => {
                self.lockspace = Some(u32::try_from(*v).map_err(|_| "lockspace out of range")?)
            }
            ("nodeid", FieldVal::U64(v)) => {
                self.nodeid = Some(u32::try_from(*v).map_err(|_| "nodeid out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("pad", FieldVal::U64(v)) => {
                self.pad = Some(u8::try_from(*v).map_err(|_| "pad out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("dstnodeid", FieldVal::U64(v)) => {
                self.dstnodeid = Some(u32::try_from(*v).map_err(|_| "dstnodeid out of range")?)
            }
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u32::try_from(*v).map_err(|_| "pid out of range")?)
            }
            ("lkid", FieldVal::U64(v)) => {
                self.lkid = Some(u32::try_from(*v).map_err(|_| "lkid out of range")?)
            }
            ("remid", FieldVal::U64(v)) => {
                self.remid = Some(u32::try_from(*v).map_err(|_| "remid out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

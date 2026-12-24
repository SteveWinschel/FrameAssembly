//! Andrew File System (AFS over Rx) (`afs`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenAFS / Transarc AFS-3 RPC Specification (UDP 7000-7009, 7021). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Andrew File System (AFS over Rx) (`afs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AfsSpec {
    /// AFS/VLDB/PT RPC opcode (503=VL_GetEntryByID, 504=VL_GetEntryByName, 130=FetchData, 134=FetchACL, 140=CreateFile) (`opcode`, range/enum: `1..=65535`).
    pub opcode: Option<u32>,
    /// Rx service ID (1=Fileserver, 50=Ubik/PT, 52=VLDB, 147=VolServer, 731=KAuth) (`serviceid`, range/enum: `1..=65535`).
    pub serviceid: Option<u16>,
    /// AFS volume ID argument (`volid`, range/enum: `0..=4294967295`).
    pub volid: Option<u32>,
    /// AFS volume type (0=RW, 1=RO, 2=BK) (`voltype`, range/enum: `0..=2`).
    pub voltype: Option<u32>,
    /// Rx epoch (`epoch`, range/enum: `0..=4294967295`).
    pub epoch: Option<u32>,
    /// Rx connection ID (`cid`, range/enum: `0..=4294967295`).
    pub cid: Option<u32>,
    /// Rx call number (`callnum`, range/enum: `0..=4294967295`).
    pub callnum: Option<u32>,
    /// Rx sequence number (`rxseq`, range/enum: `1..=4294967295`).
    pub rxseq: Option<u32>,
    /// Rx serial number (`serial`, range/enum: `1..=4294967295`).
    pub serial: Option<u32>,
    /// Rx flags (default 5=CLIENT_INIT|LAST_PKT) (`rxflags`, range/enum: `0..=255`).
    pub rxflags: Option<u8>,
    /// Rx security index (0=rxnull, 2=rxkad) (`secindex`, range/enum: `0..=3`).
    pub secindex: Option<u8>,
    /// Optional raw XDR arguments after 4-byte opcode (`argshex`, range/enum: `0..1024 bytes hex`).
    pub argshex: Option<Vec<u8>>,
}

impl<'a> AfsSpec {
    /// Applies a single parsed `afs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u16::try_from(*v).map_err(|_| "serviceid out of range")?)
            }
            ("volid", FieldVal::U64(v)) => {
                self.volid = Some(u32::try_from(*v).map_err(|_| "volid out of range")?)
            }
            ("voltype", FieldVal::U64(v)) => {
                self.voltype = Some(u32::try_from(*v).map_err(|_| "voltype out of range")?)
            }
            ("epoch", FieldVal::U64(v)) => {
                self.epoch = Some(u32::try_from(*v).map_err(|_| "epoch out of range")?)
            }
            ("cid", FieldVal::U64(v)) => {
                self.cid = Some(u32::try_from(*v).map_err(|_| "cid out of range")?)
            }
            ("callnum", FieldVal::U64(v)) => {
                self.callnum = Some(u32::try_from(*v).map_err(|_| "callnum out of range")?)
            }
            ("rxseq", FieldVal::U64(v)) => {
                self.rxseq = Some(u32::try_from(*v).map_err(|_| "rxseq out of range")?)
            }
            ("serial", FieldVal::U64(v)) => {
                self.serial = Some(u32::try_from(*v).map_err(|_| "serial out of range")?)
            }
            ("rxflags", FieldVal::U64(v)) => {
                self.rxflags = Some(u8::try_from(*v).map_err(|_| "rxflags out of range")?)
            }
            ("secindex", FieldVal::U64(v)) => {
                self.secindex = Some(u8::try_from(*v).map_err(|_| "secindex out of range")?)
            }
            ("argshex", FieldVal::Bytes(v)) => self.argshex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

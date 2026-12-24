//! Apache ZooKeeper Jute Protocol (`zookeeper`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache ZooKeeper Jute Spec (<https://zookeeper.apache.org/doc/current/zookeeperInternals.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apache ZooKeeper Jute Protocol (`zookeeper`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZookeeperSpec<'a> {
    /// 4-byte BE length prefix (`pktlen`, range/enum: `4..2^32-1`).
    pub pktlen: Option<u32>,
    /// Client transaction ID (RequestHeader.xid) (`xid`, range/enum: `-2^31..2^31-1`).
    pub xid: Option<i32>,
    /// OpCode (0=Connect, 1=Create, 4=GetData, 11=Ping, 12=GetChildren) (`opcode`, range/enum: `-2..=105`).
    pub opcode: Option<i32>,
    /// ConnectRequest protocolVersion (`protover`, range/enum: `0..=10`).
    pub protover: Option<i32>,
    /// Last seen zxid (`lastzxid`, range/enum: `0..2^63-1`).
    pub lastzxid: Option<i64>,
    /// Session timeout ms (`timeout`, range/enum: `0..2^31-1`).
    pub timeout: Option<i32>,
    /// Session ID (`sessionid`, range/enum: `0..2^63-1`).
    pub sessionid: Option<i64>,
    /// ZNode path (`path`, range/enum: `UTF-8`).
    pub path: Option<&'a str>,
    /// Set watch flag (`watch`, range/enum: `true|false`).
    pub watch: Option<bool>,
    /// Jute payload/passwd (`data`, range/enum: `0..4096 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ZookeeperSpec<'a> {
    /// Applies a single parsed `zookeeper` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u32::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("xid", FieldVal::I64(v)) => {
                self.xid = Some(i32::try_from(*v).map_err(|_| "xid out of range")?);
            }
            ("opcode", FieldVal::I64(v)) => {
                self.opcode = Some(i32::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("protover", FieldVal::I64(v)) => {
                self.protover = Some(i32::try_from(*v).map_err(|_| "protover out of range")?);
            }
            ("lastzxid", FieldVal::I64(v)) => self.lastzxid = Some(*v),
            ("timeout", FieldVal::I64(v)) => {
                self.timeout = Some(i32::try_from(*v).map_err(|_| "timeout out of range")?);
            }
            ("sessionid", FieldVal::I64(v)) => self.sessionid = Some(*v),
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("watch", FieldVal::Bool(v)) => self.watch = Some(*v),
            ("watch", FieldVal::Flag) => self.watch = Some(true),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

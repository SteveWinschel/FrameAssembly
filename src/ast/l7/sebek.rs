//! Sebek Kernel Data Capture Protocol v3 (`sebek`) Abstract Syntax Tree definitions.
//!
//! Standard: Honeynet Project Sebek v2/v3 Wire Protocol (UDP 1101). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Sebek Kernel Data Capture Protocol v3 (`sebek`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SebekSpec<'a> {
    /// Sebek magic identifier (default 0xDECAFBAD) (`magic`, range/enum: `0..4294967295`).
    pub magic: Option<u32>,
    /// Sebek protocol version (2 or 3) (`sbkver`, range/enum: `2|3`).
    pub sbkver: Option<u16>,
    /// Record type (0=read, 1=write, 2=socket, 3=open) (`sbktype`, range/enum: `0..3`).
    pub sbktype: Option<u16>,
    /// Packet sequence counter (`counter`, range/enum: `0..4294967295`).
    pub counter: Option<u32>,
    /// Capture timestamp seconds (`timesec`, range/enum: `0..4294967295`).
    pub timesec: Option<u32>,
    /// Capture timestamp microseconds (`timeusec`, range/enum: `0..999999`).
    pub timeusec: Option<u32>,
    /// Parent process ID (v3) (`parentpid`, range/enum: `0..4294967295`).
    pub parentpid: Option<u32>,
    /// Process ID (`pid`, range/enum: `0..4294967295`).
    pub pid: Option<u32>,
    /// User ID (`uid`, range/enum: `0..4294967295`).
    pub uid: Option<u32>,
    /// File descriptor (`fd`, range/enum: `0..4294967295`).
    pub fd: Option<u32>,
    /// Inode number (v3) (`inode`, range/enum: `0..4294967295`).
    pub inode: Option<u32>,
    /// Process command name (12-byte fixed NUL-padded field) (`comm`, range/enum: `max 12 bytes`).
    pub comm: Option<&'a str>,
    /// Captured keystroke/syscall data (`data`, range/enum: `utf8`).
    pub data: Option<&'a str>,
}

impl<'a> SebekSpec<'a> {
    /// Applies a single parsed `sebek` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("sbkver", FieldVal::U64(v)) => {
                self.sbkver = Some(u16::try_from(*v).map_err(|_| "sbkver out of range")?)
            }
            ("sbktype", FieldVal::U64(v)) => {
                self.sbktype = Some(u16::try_from(*v).map_err(|_| "sbktype out of range")?)
            }
            ("counter", FieldVal::U64(v)) => {
                self.counter = Some(u32::try_from(*v).map_err(|_| "counter out of range")?)
            }
            ("timesec", FieldVal::U64(v)) => {
                self.timesec = Some(u32::try_from(*v).map_err(|_| "timesec out of range")?)
            }
            ("timeusec", FieldVal::U64(v)) => {
                self.timeusec = Some(u32::try_from(*v).map_err(|_| "timeusec out of range")?)
            }
            ("parentpid", FieldVal::U64(v)) => {
                self.parentpid = Some(u32::try_from(*v).map_err(|_| "parentpid out of range")?)
            }
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u32::try_from(*v).map_err(|_| "pid out of range")?)
            }
            ("uid", FieldVal::U64(v)) => {
                self.uid = Some(u32::try_from(*v).map_err(|_| "uid out of range")?)
            }
            ("fd", FieldVal::U64(v)) => {
                self.fd = Some(u32::try_from(*v).map_err(|_| "fd out of range")?)
            }
            ("inode", FieldVal::U64(v)) => {
                self.inode = Some(u32::try_from(*v).map_err(|_| "inode out of range")?)
            }
            ("comm", FieldVal::Str(v)) => self.comm = Some(*v),
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

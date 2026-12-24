//! NetWare Core Protocol (NCP over TCP) (`ncp`) Abstract Syntax Tree definitions.
//!
//! Standard: Novell NetWare Core Protocol (NCP-over-TCP, IANA 524). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// NetWare Core Protocol (NCP over TCP) (`ncp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NcpSpec<'a> {
    /// Outer NCP-over-TCP signature (req='DmdT', rep='tNcP') (`magic`, range/enum: `req|rep`).
    pub magic: Option<&'a str>,
    /// NCP-over-TCP version field (`ncpver`, range/enum: `1..=2`).
    pub ncpver: Option<u32>,
    /// Client reply buffer size (`replybuf`, range/enum: `0..=1048576`).
    pub replybuf: Option<u32>,
    /// NCP packet type (0x1111=CreateConn, 0x2222=Request, 0x3333=Reply, 0x5555=DestroyConn) (`ncptype`, range/enum: `0x0000..=0xFFFF`).
    pub ncptype: Option<u16>,
    /// NCP sequence number (`ncpseq`, range/enum: `0..=255`).
    pub ncpseq: Option<u8>,
    /// Connection number low byte (`connlo`, range/enum: `0..=255`).
    pub connlo: Option<u8>,
    /// Task number (`task`, range/enum: `0..=255`).
    pub task: Option<u8>,
    /// Connection number high byte (`connhi`, range/enum: `0..=255`).
    pub connhi: Option<u8>,
    /// NCP function code (`func`, range/enum: `0..=255`).
    pub func: Option<u8>,
    /// Optional NCP subfunction code (`subfunc`, range/enum: `0..=255`).
    pub subfunc: Option<u8>,
    /// Optional raw NCP body bytes (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> NcpSpec<'a> {
    /// Applies a single parsed `ncp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("ncpver", FieldVal::U64(v)) => {
                self.ncpver = Some(u32::try_from(*v).map_err(|_| "ncpver out of range")?)
            }
            ("replybuf", FieldVal::U64(v)) => {
                self.replybuf = Some(u32::try_from(*v).map_err(|_| "replybuf out of range")?)
            }
            ("ncptype", FieldVal::U64(v)) => {
                self.ncptype = Some(u16::try_from(*v).map_err(|_| "ncptype out of range")?)
            }
            ("ncpseq", FieldVal::U64(v)) => {
                self.ncpseq = Some(u8::try_from(*v).map_err(|_| "ncpseq out of range")?)
            }
            ("connlo", FieldVal::U64(v)) => {
                self.connlo = Some(u8::try_from(*v).map_err(|_| "connlo out of range")?)
            }
            ("task", FieldVal::U64(v)) => {
                self.task = Some(u8::try_from(*v).map_err(|_| "task out of range")?)
            }
            ("connhi", FieldVal::U64(v)) => {
                self.connhi = Some(u8::try_from(*v).map_err(|_| "connhi out of range")?)
            }
            ("func", FieldVal::U64(v)) => {
                self.func = Some(u8::try_from(*v).map_err(|_| "func out of range")?)
            }
            ("subfunc", FieldVal::U64(v)) => {
                self.subfunc = Some(u8::try_from(*v).map_err(|_| "subfunc out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

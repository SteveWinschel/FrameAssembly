//! DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) (`dnp3sa`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 1815-2012 Clause 7 (<https://standards.ieee.org/ieee/1815/5268/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) (`dnp3sa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dnp3saSpec {
    /// DNP3 link source address (`srcaddr`, range/enum: `0..=65519`).
    pub srcaddr: Option<u16>,
    /// DNP3 link destination address (`dstaddr`, range/enum: `0..=65519`).
    pub dstaddr: Option<u16>,
    /// 0x81=Auth Request, 0x83=Auth Resp (`appfunc`, range/enum: `0x81|0x83`).
    pub appfunc: Option<u8>,
    /// Object 120 variation (1=Challenge, 2=Reply, 7=Error, 10=SessionKey) (`savar`, range/enum: `1..=15`).
    pub savar: Option<u8>,
    /// Challenge sequence number (`challengeseq`, range/enum: `0..2^32-1`).
    pub challengeseq: Option<u32>,
    /// User number (`usrnum`, range/enum: `0..=65535`).
    pub usrnum: Option<u16>,
    /// MAC algorithm (4=HMAC-SHA256-8) (`macalg`, range/enum: `1..=6`).
    pub macalg: Option<u8>,
    /// Challenge reason code (`reason`, range/enum: `1..=5`).
    pub reason: Option<u8>,
    /// Challenge bytes or MAC value (`macdata`, range/enum: `0..64 bytes`).
    pub macdata: Option<Vec<u8>>,
}

impl<'a> Dnp3saSpec {
    /// Applies a single parsed `dnp3sa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("srcaddr", FieldVal::U64(v)) => {
                self.srcaddr = Some(u16::try_from(*v).map_err(|_| "srcaddr out of range")?);
            }
            ("dstaddr", FieldVal::U64(v)) => {
                self.dstaddr = Some(u16::try_from(*v).map_err(|_| "dstaddr out of range")?);
            }
            ("appfunc", FieldVal::U64(v)) => {
                self.appfunc = Some(u8::try_from(*v).map_err(|_| "appfunc out of range")?);
            }
            ("savar", FieldVal::U64(v)) => {
                self.savar = Some(u8::try_from(*v).map_err(|_| "savar out of range")?);
            }
            ("challengeseq", FieldVal::U64(v)) => {
                self.challengeseq =
                    Some(u32::try_from(*v).map_err(|_| "challengeseq out of range")?);
            }
            ("usrnum", FieldVal::U64(v)) => {
                self.usrnum = Some(u16::try_from(*v).map_err(|_| "usrnum out of range")?);
            }
            ("macalg", FieldVal::U64(v)) => {
                self.macalg = Some(u8::try_from(*v).map_err(|_| "macalg out of range")?);
            }
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?);
            }
            ("macdata", FieldVal::Bytes(v)) => self.macdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

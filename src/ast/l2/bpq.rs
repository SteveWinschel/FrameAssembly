//! Amateur Radio BPQ AX.25 over Ethernet (0x08FF) (`bpq`) Abstract Syntax Tree definitions.
//!
//! Standard: G8BPQ Ethernet AX.25 (EtherType 0x08FF). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Amateur Radio BPQ AX.25 over Ethernet (0x08FF) (`bpq`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BpqSpec<'a> {
    /// BPQ AX.25 frame length (LE) (`bpqlen`, range/enum: `0..65535`).
    pub bpqlen: Option<u16>,
    /// Destination AX.25 callsign (`dstcall`, range/enum: `ascii<=6`).
    pub dstcall: Option<&'a str>,
    /// Source AX.25 callsign (`srccall`, range/enum: `ascii<=6`).
    pub srccall: Option<&'a str>,
    /// AX.25 control byte (0x03=UI) (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// AX.25 PID byte (0xF0=no-L3) (`axpid`, range/enum: `0..255`).
    pub axpid: Option<u8>,
}

impl<'a> BpqSpec<'a> {
    /// Applies a single parsed `bpq` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("bpqlen", FieldVal::U64(v)) => {
                self.bpqlen = Some(u16::try_from(*v).map_err(|_| "bpqlen out of range")?);
            }
            ("dstcall", FieldVal::Str(v)) => self.dstcall = Some(*v),
            ("srccall", FieldVal::Str(v)) => self.srccall = Some(*v),
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("axpid", FieldVal::U64(v)) => {
                self.axpid = Some(u8::try_from(*v).map_err(|_| "axpid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

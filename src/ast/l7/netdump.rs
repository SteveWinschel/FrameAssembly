//! Linux Netdump Protocol (`netdump`) Abstract Syntax Tree definitions.
//!
//! Standard: Red Hat Linux Netdump Crash Dump Protocol (UDP 6666). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Linux Netdump Protocol (`netdump`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetdumpSpec {
    /// 64-bit netdump magic number (`magic`, range/enum: `0..18446744073709551615`).
    pub magic: Option<u64>,
    /// Sequence number (`seqnr`, range/enum: `0..4294967295`).
    pub seqnr: Option<u32>,
    /// Netdump command (0=NONE, 1=SEND_MEM, 2=EXIT, 3=REBOOT, 4=HELLO, 5=GET_NR_PAGES, 6=PRINT_STATUS) (`command`, range/enum: `0..10`).
    pub command: Option<u32>,
    /// From parameter (`fromval`, range/enum: `0..4294967295`).
    pub fromval: Option<u32>,
    /// To parameter (`toval`, range/enum: `0..4294967295`).
    pub toval: Option<u32>,
    /// Reply code (`code`, range/enum: `0..4294967295`).
    pub code: Option<u32>,
    /// Info field (`info`, range/enum: `0..4294967295`).
    pub info: Option<u32>,
}

impl<'a> NetdumpSpec {
    /// Applies a single parsed `netdump` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => self.magic = Some(*v),
            ("seqnr", FieldVal::U64(v)) => {
                self.seqnr = Some(u32::try_from(*v).map_err(|_| "seqnr out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u32::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("fromval", FieldVal::U64(v)) => {
                self.fromval = Some(u32::try_from(*v).map_err(|_| "fromval out of range")?);
            }
            ("toval", FieldVal::U64(v)) => {
                self.toval = Some(u32::try_from(*v).map_err(|_| "toval out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u32::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("info", FieldVal::U64(v)) => {
                self.info = Some(u32::try_from(*v).map_err(|_| "info out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

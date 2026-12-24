//! iPerf3 Speed Test Control (`iperf3`) Abstract Syntax Tree definitions.
//!
//! Standard: ESnet iPerf3 Protocol. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// iPerf3 Speed Test Control (`iperf3`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iperf3Spec<'a> {
    /// 37-byte NUL-terminated control cookie (`cookie`, range/enum: `36 chars`).
    pub cookie: Option<&'a str>,
    /// Emit 1-byte iPerf3 state transition (`state`, range/enum: `1..16`).
    pub state: Option<u8>,
    /// State 1 (TEST_START) (`teststart`, range/enum: `bool`).
    pub teststart: bool,
    /// State 2 (TEST_RUNNING) (`testrunning`, range/enum: `bool`).
    pub testrunning: bool,
    /// State 4 (TEST_END) (`testend`, range/enum: `bool`).
    pub testend: bool,
    /// State 9 (PARAM_EXCHANGE) (`paramexchg`, range/enum: `bool`).
    pub paramexchg: bool,
    /// State 10 (CREATE_STREAMS) (`createstrm`, range/enum: `bool`).
    pub createstrm: bool,
    /// State 13 (EXCHANGE_RESULTS) (`exchgresults`, range/enum: `bool`).
    pub exchgresults: bool,
    /// State 14 (DISPLAY_RESULTS) (`displayres`, range/enum: `bool`).
    pub displayres: bool,
    /// State 16 (IPERF_DONE) (`iperfdone`, range/enum: `bool`).
    pub iperfdone: bool,
    /// Optional length-prefixed JSON parameters/results (`jsonparams`, range/enum: `JSON`).
    pub jsonparams: Option<&'a str>,
}

impl<'a> Iperf3Spec<'a> {
    /// Applies a single parsed `iperf3` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cookie", FieldVal::Str(v)) => self.cookie = Some(*v),
            ("state", FieldVal::U64(v)) => {
                self.state = Some(u8::try_from(*v).map_err(|_| "state out of range")?)
            }
            ("teststart", FieldVal::Flag) => self.teststart = true,
            ("testrunning", FieldVal::Flag) => self.testrunning = true,
            ("testend", FieldVal::Flag) => self.testend = true,
            ("paramexchg", FieldVal::Flag) => self.paramexchg = true,
            ("createstrm", FieldVal::Flag) => self.createstrm = true,
            ("exchgresults", FieldVal::Flag) => self.exchgresults = true,
            ("displayres", FieldVal::Flag) => self.displayres = true,
            ("iperfdone", FieldVal::Flag) => self.iperfdone = true,
            ("jsonparams", FieldVal::Str(v)) => self.jsonparams = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

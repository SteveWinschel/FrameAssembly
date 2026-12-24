//! Gearman Job Server Protocol (`gearman`) Abstract Syntax Tree definitions.
//!
//! Standard: Gearman Binary Protocol Specification (IANA TCP 4730). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Gearman Job Server Protocol (`gearman`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GearmanSpec<'a> {
    /// Use \0REQ client/worker request magic (default) (`req`, range/enum: `bool`).
    pub req: bool,
    /// Use \0RES server response magic (`res`, range/enum: `bool`).
    pub res: bool,
    /// Gearman packet type code (1=CAN_DO, 7=SUBMIT_JOB, 9=GRAB_JOB, 11=JOB_ASSIGN, 13=WORK_COMPLETE, 19=ERROR) (`pkttype`, range/enum: `1..42`).
    pub pkttype: Option<u32>,
    /// Shortcut for CAN_DO (type 1) (`cando`, range/enum: `bool`).
    pub cando: bool,
    /// Shortcut for CANT_DO (type 2) (`cantdo`, range/enum: `bool`).
    pub cantdo: bool,
    /// Shortcut for SUBMIT_JOB (type 7) (`submitjob`, range/enum: `bool`).
    pub submitjob: bool,
    /// Shortcut for GRAB_JOB (type 9) (`grabjob`, range/enum: `bool`).
    pub grabjob: bool,
    /// Shortcut for JOB_ASSIGN (type 11) (`jobassign`, range/enum: `bool`).
    pub jobassign: bool,
    /// Shortcut for WORK_COMPLETE (type 13) (`workcomplete`, range/enum: `bool`).
    pub workcomplete: bool,
    /// Worker identifier for SET_CLIENT_ID (type 22) (`workerid`, range/enum: `utf8`).
    pub workerid: Option<&'a str>,
    /// Registered/submitted job function name (`funcname`, range/enum: `utf8`).
    pub funcname: Option<&'a str>,
    /// Server-assigned job handle string (`jobhandle`, range/enum: `utf8`).
    pub jobhandle: Option<&'a str>,
    /// Client-supplied unique job coalescing ID (`uniqueid`, range/enum: `utf8`).
    pub uniqueid: Option<&'a str>,
    /// Error code string for ERROR (type 19) (`errcode`, range/enum: `utf8`).
    pub errcode: Option<&'a str>,
    /// Explicit override for header data length field (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u32>,
}

impl<'a> GearmanSpec<'a> {
    /// Applies a single parsed `gearman` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("req", FieldVal::Flag) => self.req = true,
            ("res", FieldVal::Flag) => self.res = true,
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u32::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("cando", FieldVal::Flag) => self.cando = true,
            ("cantdo", FieldVal::Flag) => self.cantdo = true,
            ("submitjob", FieldVal::Flag) => self.submitjob = true,
            ("grabjob", FieldVal::Flag) => self.grabjob = true,
            ("jobassign", FieldVal::Flag) => self.jobassign = true,
            ("workcomplete", FieldVal::Flag) => self.workcomplete = true,
            ("workerid", FieldVal::Str(v)) => self.workerid = Some(*v),
            ("funcname", FieldVal::Str(v)) => self.funcname = Some(*v),
            ("jobhandle", FieldVal::Str(v)) => self.jobhandle = Some(*v),
            ("uniqueid", FieldVal::Str(v)) => self.uniqueid = Some(*v),
            ("errcode", FieldVal::Str(v)) => self.errcode = Some(*v),
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u32::try_from(*v).map_err(|_| "datalen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

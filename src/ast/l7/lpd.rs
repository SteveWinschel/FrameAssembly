//! Line Printer Daemon Protocol (LPD/LPR) (`lpd`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1179 (Line Printer Daemon Protocol, IANA TCP 515). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Line Printer Daemon Protocol (LPD/LPR) (`lpd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LpdSpec<'a> {
    /// RFC 1179 command code (1=PrintWaitingJobs, 2=ReceiveJob, 3=SendQueueShort, 4=SendQueueLong, 5=RemoveJobs) (`cmd`, range/enum: `1..=5`).
    pub cmd: Option<u8>,
    /// Target printer queue name (`queue`, range/enum: `1..64 ASCII chars`).
    pub queue: Option<&'a str>,
    /// Optional subcommand when sending job data (1=Abort, 2=ControlFile, 3=DataFile) (`subcmd`, range/enum: `0..=3`).
    pub subcmd: Option<u8>,
    /// Subcommand file byte count (`count`, range/enum: `0..=104857600`).
    pub count: Option<u64>,
    /// Control/data filename (e.g., cfA001host / dfA001host) (`filename`, range/enum: `0..128 ASCII chars`).
    pub filename: Option<&'a str>,
    /// Optional username/list filter for cmd 3/4/5 (`agent`, range/enum: `0..64 ASCII chars`).
    pub agent: Option<&'a str>,
    /// Optional job number for RemoveJobs (`jobnum`, range/enum: `0..=999`).
    pub jobnum: Option<u32>,
    /// Optional H-line originating host in control file (`ctrlhost`, range/enum: `0..64 ASCII chars`).
    pub ctrlhost: Option<&'a str>,
    /// Optional P-line user in control file (`ctrluser`, range/enum: `0..64 ASCII chars`).
    pub ctrluser: Option<&'a str>,
    /// Optional T-line document title (`ctrltitle`, range/enum: `0..128 ASCII chars`).
    pub ctrltitle: Option<&'a str>,
}

impl<'a> LpdSpec<'a> {
    /// Applies a single parsed `lpd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("queue", FieldVal::Str(v)) => self.queue = Some(*v),
            ("subcmd", FieldVal::U64(v)) => {
                self.subcmd = Some(u8::try_from(*v).map_err(|_| "subcmd out of range")?)
            }
            ("count", FieldVal::U64(v)) => self.count = Some(*v),
            ("filename", FieldVal::Str(v)) => self.filename = Some(*v),
            ("agent", FieldVal::Str(v)) => self.agent = Some(*v),
            ("jobnum", FieldVal::U64(v)) => {
                self.jobnum = Some(u32::try_from(*v).map_err(|_| "jobnum out of range")?)
            }
            ("ctrlhost", FieldVal::Str(v)) => self.ctrlhost = Some(*v),
            ("ctrluser", FieldVal::Str(v)) => self.ctrluser = Some(*v),
            ("ctrltitle", FieldVal::Str(v)) => self.ctrltitle = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

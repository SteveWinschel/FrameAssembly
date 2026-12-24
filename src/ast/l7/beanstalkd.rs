//! Beanstalkd Work Queue Protocol (`beanstalkd`) Abstract Syntax Tree definitions.
//!
//! Standard: Beanstalkd Protocol Spec (<https://raw.githubusercontent.com/beanstalkd/beanstalkd/master/doc/protocol.txt>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Beanstalkd Work Queue Protocol (`beanstalkd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BeanstalkdSpec<'a> {
    /// Beanstalkd command (`command`, range/enum: `put|use|reserve|delete|release|bury|touch|watch|ignore|peek|stats|quit`).
    pub command: Option<&'a str>,
    /// Tube name for use/watch/ignore (`tube`, range/enum: `ASCII`).
    pub tube: Option<&'a str>,
    /// Job priority (`priority`, range/enum: `0..2^32-1`).
    pub priority: Option<u32>,
    /// Job delay seconds (`delay`, range/enum: `0..2^32-1`).
    pub delay: Option<u32>,
    /// Time-to-run seconds (`ttr`, range/enum: `1..2^32-1`).
    pub ttr: Option<u32>,
    /// Job ID (`jobid`, range/enum: `1..2^64-1`).
    pub jobid: Option<u64>,
    /// Server status token (`status`, range/enum: `INSERTED|RESERVED|DELETED|OK|NOT_FOUND|TIMED_OUT`).
    pub status: Option<&'a str>,
    /// Job body payload (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<&'a str>,
}

impl<'a> BeanstalkdSpec<'a> {
    /// Applies a single parsed `beanstalkd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("tube", FieldVal::Str(v)) => self.tube = Some(*v),
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u32::try_from(*v).map_err(|_| "priority out of range")?);
            }
            ("delay", FieldVal::U64(v)) => {
                self.delay = Some(u32::try_from(*v).map_err(|_| "delay out of range")?);
            }
            ("ttr", FieldVal::U64(v)) => {
                self.ttr = Some(u32::try_from(*v).map_err(|_| "ttr out of range")?);
            }
            ("jobid", FieldVal::U64(v)) => self.jobid = Some(*v),
            ("status", FieldVal::Str(v)) => self.status = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

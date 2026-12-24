//! Kismet Client/Server Protocol (`kismet`) Abstract Syntax Tree definitions.
//!
//! Standard: Kismet Classic Text Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Kismet Client/Server Protocol (`kismet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KismetSpec<'a> {
    /// Emit '*KISMET: &lt;ver&gt;\n' (`banner`, range/enum: `bool`).
    pub banner: bool,
    /// Emit '*TIME: &lt;epoch&gt;\n' (`time`, range/enum: `bool`).
    pub time: bool,
    /// Emit '*PROTOCOLS: ...\n' (`proto`, range/enum: `bool`).
    pub proto: bool,
    /// Emit '*STATUS: ...\n' (`status`, range/enum: `bool`).
    pub status: bool,
    /// Emit client command '!&lt;id&gt; &lt;CMD&gt;\n' (`clientcmd`, range/enum: `bool`).
    pub clientcmd: bool,
    /// Protocol line tag (`tag`, range/enum: `ASCII`).
    pub tag: Option<&'a str>,
    /// Payload text after tag (`text`, range/enum: `ASCII`).
    pub text: Option<&'a str>,
    /// Command sequence ID for client commands (`cmdid`, range/enum: `0..4294967295`).
    pub cmdid: Option<u32>,
    /// Kismet version string (`version`, range/enum: `ASCII`).
    pub version: Option<&'a str>,
    /// Epoch timestamp for *TIME (`epoch`, range/enum: `0..4294967295`).
    pub epoch: Option<u32>,
}

impl<'a> KismetSpec<'a> {
    /// Applies a single parsed `kismet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("banner", FieldVal::Flag) => self.banner = true,
            ("time", FieldVal::Flag) => self.time = true,
            ("proto", FieldVal::Flag) => self.proto = true,
            ("status", FieldVal::Flag) => self.status = true,
            ("clientcmd", FieldVal::Flag) => self.clientcmd = true,
            ("tag", FieldVal::Str(v)) => self.tag = Some(*v),
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            ("cmdid", FieldVal::U64(v)) => {
                self.cmdid = Some(u32::try_from(*v).map_err(|_| "cmdid out of range")?)
            }
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("epoch", FieldVal::U64(v)) => {
                self.epoch = Some(u32::try_from(*v).map_err(|_| "epoch out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

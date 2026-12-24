//! STANAG 5066 SIS Layer (`s5066sis`) Abstract Syntax Tree definitions.
//!
//! Standard: NATO STANAG 5066 Annex A (SIS). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// STANAG 5066 SIS Layer (`s5066sis`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct S5066sisSpec<'a> {
    /// S5066 SIS version byte (`version`, range/enum: `0..=15`).
    pub version: Option<u8>,
    /// S_Primitive PDU type (1=S_BIND_REQUEST) (`pdutype`, range/enum: `bindreq|bindacc|bindrej|unbindreq|unbindind|unidata|expunidata|u8`).
    pub pdutype: Option<&'a str>,
    /// Service Access Point ID (`sapid`, range/enum: `0..=15`).
    pub sapid: Option<u8>,
    /// Client priority rank (`rank`, range/enum: `0..=15`).
    pub rank: Option<u8>,
    /// Service type transmission mode (`txmode`, range/enum: `0..=15`).
    pub txmode: Option<u8>,
    /// Delivery confirmation mode (`confirm`, range/enum: `0..=3`).
    pub confirm: Option<u8>,
    /// Require in-order delivery (`inorder`, range/enum: `true|false`).
    pub inorder: Option<bool>,
    /// Extended service type field flag (`extended`, range/enum: `true|false`).
    pub extended: Option<bool>,
    /// Minimum number of retransmissions (`retries`, range/enum: `0..=15`).
    pub retries: Option<u8>,
    /// S_Primitive trailing body bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> S5066sisSpec<'a> {
    /// Applies a single parsed `s5066sis` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("pdutype", FieldVal::Str(v)) => self.pdutype = Some(*v),
            ("sapid", FieldVal::U64(v)) => {
                self.sapid = Some(u8::try_from(*v).map_err(|_| "sapid out of range")?)
            }
            ("rank", FieldVal::U64(v)) => {
                self.rank = Some(u8::try_from(*v).map_err(|_| "rank out of range")?)
            }
            ("txmode", FieldVal::U64(v)) => {
                self.txmode = Some(u8::try_from(*v).map_err(|_| "txmode out of range")?)
            }
            ("confirm", FieldVal::U64(v)) => {
                self.confirm = Some(u8::try_from(*v).map_err(|_| "confirm out of range")?)
            }
            ("inorder", FieldVal::Bool(v)) => self.inorder = Some(*v),
            ("inorder", FieldVal::Flag) => self.inorder = Some(true),
            ("extended", FieldVal::Bool(v)) => self.extended = Some(*v),
            ("extended", FieldVal::Flag) => self.extended = Some(true),
            ("retries", FieldVal::U64(v)) => {
                self.retries = Some(u8::try_from(*v).map_err(|_| "retries out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

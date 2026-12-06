//! Internet Storage Name Service (iSNS, RFC 4171) Abstract Syntax Tree definitions.
//!
//! This module defines [`IsnsSpec`], the zero-copy AST representation of an RFC 4171 iSNSP
//! control frame transported over TCP or UDP port `3205`. Each message begins with a 12-byte
//! big-endian header (`version = 0x0001`, `function_id`, `pdu_length`, `flags`, `txid`,
//! `seqid`) followed by 4-byte-padded iSNS attribute TLVs such as `iSCSI Name` (`tag = 32`).

/// Internet Storage Name Service (iSNS, RFC 4171) specification.
///
/// Syntax mapping: `isns [devattrreg | devattrqry | devgetnext | scn] [response] [txid <u16>] [iscsiname <str>]`
#[doc(alias = "isns")]
#[doc(alias = "iSNSP")]
#[doc(alias = "RFC 4171")]
#[doc(alias = "3205")]
#[doc(alias = "devattrreg")]
#[doc(alias = "devattrqry")]
#[doc(alias = "devgetnext")]
#[doc(alias = "scn")]
#[doc(alias = "response")]
#[doc(alias = "txid")]
#[doc(alias = "iscsiname")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IsnsSpec<'a> {
    /// Emit `DevAttrReg` (`function_id = 0x0001`, zero-arg default).
    pub is_dev_attr_reg: bool,
    /// Emit `DevAttrQry` (`function_id = 0x0002`).
    pub is_dev_attr_qry: bool,
    /// Emit `DevGetNext` (`function_id = 0x0003`).
    pub is_dev_get_next: bool,
    /// Emit `SCN` State Change Notification (`function_id = 0x0008`).
    pub is_scn: bool,
    /// Set response bit `0x8000` on `function_id` and prepend a 4-byte success status.
    pub is_response: bool,
    /// Optional 16-bit iSNSP Transaction Identifier (`txid <u16>`, default `1`).
    pub txid: Option<u16>,
    /// Optional iSCSI Qualified Name encoded inside attribute TLV `32` (`iscsiname <str>`).
    pub iscsi_name: Option<&'a str>,
}

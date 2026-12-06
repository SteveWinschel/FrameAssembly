//! LonTalk / CEA-852 CNIP (`lon`) Layer 7 AST definitions.
//!
//! This module defines [`LonSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing CEA-852 Component Network IP (CNIP) tunneling frames encapsulating LonTalk NPDUs
//! and APDUs over UDP port `1628`. Every field in [`LonSpec`] is optional so bare `lon` emits a
//! valid CNIP `Data` packet carrying a LonTalk NPDU targeting `subnet 1` and `node 2`, while
//! `data`, `config`, `statusreq`, `statusresp`, `sessionid`, `subnet`, and `node` customize headers.
//!
//! Canonical `.frasm` syntax:
//! `a -> b lon [data|config|statusreq|statusresp] [sessionid <u32>] [subnet <u8>] [node <u8>]`

/// LonTalk / CEA-852 CNIP (`lon`, UDP `1628`) building automation protocol specification.
///
/// Syntax mapping: `lon [data|config|statusreq|statusresp] [sessionid <u32>] [subnet <u8>] [node <u8>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(alias = "lon")]
#[doc(alias = "lontalk")]
#[doc(alias = "cea-852")]
#[doc(alias = "cnip")]
#[doc(alias = "1628")]
#[doc(alias = "data")]
#[doc(alias = "config")]
#[doc(alias = "statusreq")]
#[doc(alias = "statusresp")]
#[doc(alias = "sessionid")]
#[doc(alias = "subnet")]
#[doc(alias = "node")]
pub struct LonSpec<'a> {
    /// CEA-852 CNIP packet type selector (`"data"`, `"config"`, `"statusreq"`, or `"statusresp"`).
    pub msg_type: Option<&'a str>,
    /// 32-bit CEA-852 CNIP session identifier (`sessionid <u32>`, default `1`).
    pub session_id: Option<u32>,
    /// LonTalk destination subnet identifier (`subnet <u8>`, default `1`).
    pub subnet: Option<u8>,
    /// LonTalk destination node identifier (`node <u8>`, default `2`).
    pub node: Option<u8>,
}

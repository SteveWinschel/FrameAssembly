//! NetBIOS Session Service (NBSS, RFC 1001 / RFC 1002) Layer 7 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for RFC 1001 / RFC 1002 NetBIOS
//! Session Service (`nbss`) packets carried over TCP port `139`. Encodes the 4-byte NBSS
//! header (`0x81` Session Request, `0x82` Positive Session Response, `0x83` Negative Session
//! Response, `0x84` Retarget Session Response, `0x85` Session Keep-Alive, or `0x00` Session
//! Message) and RFC 1001 34-byte First-Level Encoded `calledname` and `callingname` labels.
//!
//! Canonical `.frasm` syntax:
//! `a -> b nbss [sessionreq | posresp | negresp | retarget | keepalive | message] [calledname "<str>"] [callingname "<str>"]`

/// RFC 1001 / RFC 1002 NetBIOS Session Service (`nbss`, TCP port `139`) specification.
///
/// Syntax mapping: `nbss [sessionreq | posresp | negresp | retarget | keepalive | message] [calledname "<str>"] [callingname "<str>"]`
#[doc(alias = "nbss")]
#[doc(alias = "NBSS")]
#[doc(alias = "RFC 1001")]
#[doc(alias = "RFC 1002")]
#[doc(alias = "139")]
#[doc(alias = "sessionreq")]
#[doc(alias = "posresp")]
#[doc(alias = "negresp")]
#[doc(alias = "retarget")]
#[doc(alias = "keepalive")]
#[doc(alias = "message")]
#[doc(alias = "calledname")]
#[doc(alias = "callingname")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NbssSpec<'a> {
    /// NBSS packet type (`sessionreq`, `posresp`, `negresp`, `retarget`, `keepalive`, `message`, default `sessionreq`).
    pub msg_type: Option<&'a str>,
    /// NetBIOS Called Name encoded via RFC 1001 First-Level Encoding (`calledname "<str>"`, default `"SERVER"`).
    pub called_name: Option<&'a str>,
    /// NetBIOS Calling Name encoded via RFC 1001 First-Level Encoding (`callingname "<str>"`, default `"CLIENT"`).
    pub calling_name: Option<&'a str>,
}

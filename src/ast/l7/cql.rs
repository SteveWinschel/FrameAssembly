//! Apache Cassandra Query Language (CQL Binary Protocol v4) Abstract Syntax Tree definitions.
//!
//! This module defines [`CqlSpec`], the zero-copy AST representation of a CQL v4 frame
//! transported over TCP port `9042`. Every frame opens with a 9-byte big-endian header:
//! `version` (`0x04` request / `0x84` response), `flags` (`0`), 16-bit `stream`, 8-bit `opcode`
//! (`OPTIONS`, `SUPPORTED`, `STARTUP`, `READY`, `QUERY`, `RESULT`, `AUTH_RESPONSE`), and
//! 32-bit body length.

/// Apache Cassandra Query Language (CQL Binary Protocol v4) specification.
///
/// Syntax mapping: `cql [options | supported | startup | ready | query | result | authresponse] [streamid <u16>] [query <str>]`
#[doc(alias = "cql")]
#[doc(alias = "Cassandra")]
#[doc(alias = "CQL v4")]
#[doc(alias = "9042")]
#[doc(alias = "options")]
#[doc(alias = "supported")]
#[doc(alias = "startup")]
#[doc(alias = "ready")]
#[doc(alias = "query")]
#[doc(alias = "result")]
#[doc(alias = "authresponse")]
#[doc(alias = "streamid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CqlSpec<'a> {
    /// Emit CQL `OPTIONS` request frame (`opcode = 0x05`, zero-arg default).
    pub is_options: bool,
    /// Emit CQL `SUPPORTED` response frame (`opcode = 0x06`).
    pub is_supported: bool,
    /// Emit CQL `STARTUP` request frame (`opcode = 0x01`).
    pub is_startup: bool,
    /// Emit CQL `READY` response frame (`opcode = 0x02`).
    pub is_ready: bool,
    /// Emit CQL `QUERY` request frame (`opcode = 0x07`).
    pub is_query: bool,
    /// Emit CQL `RESULT` (`VOID`) response frame (`opcode = 0x08`).
    pub is_result: bool,
    /// Emit CQL `AUTH_RESPONSE` request frame (`opcode = 0x0F`).
    pub is_auth_response: bool,
    /// Optional 16-bit CQL frame `stream` identifier (default `0`).
    pub stream_id: Option<u16>,
    /// Optional CQL query string carried inside `QUERY` frames (`query <str>`).
    pub query: Option<&'a str>,
}

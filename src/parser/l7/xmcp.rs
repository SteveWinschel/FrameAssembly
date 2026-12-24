//! eXtensible Messaging Client Protocol (XMCP) (`xmcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xmcp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xmcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgclass",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgmethod",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "clienthandle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "servicever",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "domainname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "realm",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reason",
        kind: FieldKind::Str,
    },
];

/// Parses a `xmcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xmcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xmcp, "xmcp", FIELDS, input)
}

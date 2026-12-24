//! Automatic Multicast Tunneling (AMT) (`amt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `amt` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `amt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "discovery",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "adv",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "request",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "update",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "teardown",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "lflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "relayip",
        kind: FieldKind::Ip,
    },
];

/// Parses a `amt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_amt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Amt, "amt", FIELDS, input)
}

//! Nokia CIMD SMSC Protocol (`cimd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cimd` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cimd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "login",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "logout",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "submitmsg",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "delivermsg",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "alive",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pass",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "destaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "origaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "omitck",
        kind: FieldKind::Flag,
    },
];

/// Parses a `cimd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cimd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cimd, "cimd", FIELDS, input)
}

//! 3GPP2 A11 Signaling (`a11`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `a11` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `a11`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "regreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regrep",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regupd",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "regack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessupd",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lifetime",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "homeaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "homeagent",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "coa",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
];

/// Parses a `a11` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_a11_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::A11, "a11", FIELDS, input)
}

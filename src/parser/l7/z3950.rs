//! ANSI/NISO Z39.50 Information Retrieval Protocol (`z3950`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `z3950` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `z3950`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "apdu",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "refid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "protoversion",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "options",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "prefmsgsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "excrecsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "implid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "implname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "implver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "idauth",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "database",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "querystr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "closereason",
        kind: FieldKind::U8,
    },
];

/// Parses a `z3950` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_z3950_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Z3950, "z3950", FIELDS, input)
}

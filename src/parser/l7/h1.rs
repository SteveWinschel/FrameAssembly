//! Siemens SINEC H1 Protocol (`h1`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `h1` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `h1`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "h1len",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "org",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dbnr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dwnr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dlen",
        kind: FieldKind::I16,
    },
    FieldSpec {
        name: "resvalue",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tpduref",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eot",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "reqblocktype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "h1data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `h1` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_h1_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::H1, "h1", FIELDS, input)
}

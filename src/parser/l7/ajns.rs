//! AllJoyn Name Service Protocol (`ajns`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ajns` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ajns`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sendver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "questions",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "answers",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timer",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "busname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "guid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "nsport",
        kind: FieldKind::U16,
    },
];

/// Parses a `ajns` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ajns_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ajns, "ajns", FIELDS, input)
}

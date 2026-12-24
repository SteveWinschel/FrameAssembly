//! Xyplex Terminal Server Protocol (`xyplex`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xyplex` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xyplex`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "type",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pad",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "serverport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "returnport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `xyplex` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xyplex_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xyplex, "xyplex", FIELDS, input)
}

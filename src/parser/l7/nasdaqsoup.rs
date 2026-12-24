//! Nasdaq SoupTCP v2.0 (`nasdaqsoup`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nasdaqsoup` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nasdaqsoup`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "session",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rejectcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
];

/// Parses a `nasdaqsoup` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nasdaqsoup_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nasdaqsoup, "nasdaqsoup", FIELDS, input)
}

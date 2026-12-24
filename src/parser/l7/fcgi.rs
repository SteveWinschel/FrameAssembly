//! FastCGI Web Server Protocol (`fcgi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fcgi` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fcgi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rectype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "contentlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paddinglen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `fcgi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fcgi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fcgi, "fcgi", FIELDS, input)
}

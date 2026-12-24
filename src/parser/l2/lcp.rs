//! PPP Link Control Protocol (`lcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lcp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mru",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "magicnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "authproto",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lcp, "lcp", FIELDS, input)
}

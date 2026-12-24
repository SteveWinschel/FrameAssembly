//! IEEE 1722 ACF MOST (`acfmost`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `acfmost` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `acfmost`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "busid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "busdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `acfmost` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_acfmost_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Acfmost, "acfmost", FIELDS, input)
}

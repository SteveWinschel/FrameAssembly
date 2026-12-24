//! ITU-T H.501 Mobility (`h501`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `h501` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `h501`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "annexgver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hopcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "replyaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nonstandard",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "perbytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `h501` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_h501_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::H501, "h501", FIELDS, input)
}

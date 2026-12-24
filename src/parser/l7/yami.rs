//! YAMI4 Messaging Protocol (`yami`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `yami` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `yami`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "framenum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hdrsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `yami` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_yami_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Yami, "yami", FIELDS, input)
}

//! Arista Vendor Specific Protocol (`avsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `avsp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `avsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tsver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tai",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sec",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "nsec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "deviceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "portid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "hwinfo",
        kind: FieldKind::Hex,
    },
];

/// Parses a `avsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_avsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Avsp, "avsp", FIELDS, input)
}

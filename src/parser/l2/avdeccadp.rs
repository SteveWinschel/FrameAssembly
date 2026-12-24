//! IEEE 1722.1 AVDECC Discovery (ADP) (`avdeccadp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `avdeccadp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `avdeccadp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "validtime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "entityid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "modelid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "entitycaps",
        kind: FieldKind::U32,
    },
];

/// Parses a `avdeccadp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_avdeccadp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Avdeccadp, "avdeccadp", FIELDS, input)
}

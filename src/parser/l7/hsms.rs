//! SEMI E37 HSMS (`hsms`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hsms` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hsms`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "wbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "streamnum",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "function",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "stype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "systembytes",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "secsdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hsms` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hsms_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hsms, "hsms", FIELDS, input)
}

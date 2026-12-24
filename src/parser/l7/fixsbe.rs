//! FIX Simple Binary Encoding (SBE) w/ SOFH (`fixsbe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fixsbe` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fixsbe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "enctype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "blocklen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "templateid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "schemaid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "schemaver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `fixsbe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fixsbe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fixsbe, "fixsbe", FIELDS, input)
}

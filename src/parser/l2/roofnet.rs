//! MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `roofnet` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `roofnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nlinks",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nextent",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `roofnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_roofnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Roofnet, "roofnet", FIELDS, input)
}

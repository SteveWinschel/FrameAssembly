//! Broadcom/Bosch BRP Protocol (`brp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `brp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `brp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "brptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "trans",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "stat",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "dstip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `brp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_brp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Brp, "brp", FIELDS, input)
}

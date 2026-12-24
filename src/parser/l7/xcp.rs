//! ASAM MCD-1 XCP on Ethernet v1.4 (`xcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xcp` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "counter",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `xcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xcp, "xcp", FIELDS, input)
}

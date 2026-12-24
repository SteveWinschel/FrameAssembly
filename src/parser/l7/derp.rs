//! Tailscale DERP Wire Protocol (TCP 3340) (`derp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `derp` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `derp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "serverkey",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "upgrade",
        kind: FieldKind::Flag,
    },
];

/// Parses a `derp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_derp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Derp, "derp", FIELDS, input)
}

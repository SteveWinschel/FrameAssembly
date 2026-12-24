//! VXLAN Generic Protocol Extension (VXLAN-GPE) (`vxlangpe`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vxlangpe` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vxlangpe`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ibit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "bbit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "obit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nxtproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vni",
        kind: FieldKind::U32,
    },
];

/// Parses a `vxlangpe` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vxlangpe_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vxlangpe, "vxlangpe", FIELDS, input)
}

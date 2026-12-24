//! MPLS SAToP Pseudowire over UDP (RFC 4553) (`pwsatopcw`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pwsatopcw` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pwsatopcw`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "bits03",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pwsatopcw` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pwsatopcw_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pwsatopcw, "pwsatopcw", FIELDS, input)
}

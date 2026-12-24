//! DMTF DSP0274 Security Protocol and Data Model (SPDM) over MCTP (`msgtype = 0x05`) (`spdm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `spdm` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `spdm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dsteid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "spdmver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "param1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "param2",
        kind: FieldKind::U8,
    },
];

/// Parses a `spdm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_spdm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Spdm, "spdm", FIELDS, input)
}

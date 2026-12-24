//! DMTF DSP0240 Platform Level Data Model (PLDM) over MCTP (`msgtype = 0x01`) (`pldm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pldm` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pldm`.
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
        name: "rq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "dgram",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "instid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pldmtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compcode",
        kind: FieldKind::U8,
    },
];

/// Parses a `pldm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pldm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pldm, "pldm", FIELDS, input)
}

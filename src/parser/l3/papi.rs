//! Aruba Process Application Programming Interface (PAPI) (`papi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `papi` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `papi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcipval",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "dstipval",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "srcportval",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstportval",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `papi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_papi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Papi, "papi", FIELDS, input)
}

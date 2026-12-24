//! VITA 49 VITA Radio Transport (VRT) (`vrt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `vrt` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `vrt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cidflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tsmflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tsi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tsf",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktcnt",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "wordlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tsint",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `vrt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_vrt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Vrt, "vrt", FIELDS, input)
}

//! Distributed Checksum Clearinghouse Protocol (DCC) (`dcc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dcc` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dcc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dcclen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dccver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dccop",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dcctag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dccflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dccseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyck",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "fuz1ck",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "fuz2ck",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "targetcnt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "brand",
        kind: FieldKind::Str,
    },
];

/// Parses a `dcc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dcc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dcc, "dcc", FIELDS, input)
}

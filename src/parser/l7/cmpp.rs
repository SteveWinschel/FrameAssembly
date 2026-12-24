//! China Mobile Point-to-Point SMS Protocol (CMPP) (`cmpp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cmpp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cmpp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "totallen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "commandid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "connect",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "submit",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "deliver",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "activetest",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "terminate",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "seqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "content",
        kind: FieldKind::Str,
    },
];

/// Parses a `cmpp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cmpp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cmpp, "cmpp", FIELDS, input)
}

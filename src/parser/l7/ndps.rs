//! Novell Distributed Print System (NDPS) (`ndps`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ndps` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ndps`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "xid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rpcver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "program",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "progver",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "proc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "lastfrag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "credflavor",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "verfflavor",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ndps` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ndps_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ndps, "ndps", FIELDS, input)
}

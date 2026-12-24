//! PANA (Protocol for Carrying Authentication for Network Access) (`pana`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pana` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pana`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "request",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "start",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "complete",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "auth",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ping",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "avps",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pana` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pana_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pana, "pana", FIELDS, input)
}

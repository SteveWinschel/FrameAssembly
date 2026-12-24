//! Cisco GED-125 Protocol (`ged125`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ged125` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ged125`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgval",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "invokeid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dialogueid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sendseqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "idletimeout",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "causecode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "callid",
        kind: FieldKind::U32,
    },
];

/// Parses a `ged125` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ged125_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ged125, "ged125", FIELDS, input)
}

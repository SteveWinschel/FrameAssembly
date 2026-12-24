//! Open Control Protocol (OCP.1 / AES70) (`ocp1`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ocp1` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ocp1`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "syncval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgcount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "heartbeat",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "heartbeatms",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "targetono",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "methodlevel",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "methodidx",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ocp1` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ocp1_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ocp1, "ocp1", FIELDS, input)
}

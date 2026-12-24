//! openSAFETY over UDP (`opensafetyudp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `opensafetyudp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `opensafetyudp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cyclic",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "counter",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sender",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "datapoint",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "saddr",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "domain",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ct",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "udid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "safetydata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `opensafetyudp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_opensafetyudp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Opensafetyudp, "opensafetyudp", FIELDS, input)
}

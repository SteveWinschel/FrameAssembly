//! EPICS Channel Access (CA) (`epicsca`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `epicsca` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `epicsca`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datacount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "param1",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "param2",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `epicsca` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_epicsca_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Epicsca, "epicsca", FIELDS, input)
}

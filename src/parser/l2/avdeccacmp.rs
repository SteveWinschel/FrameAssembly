//! IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `avdeccacmp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `avdeccacmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "validtime",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "entityid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "modelid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "entitycaps",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "talkersources",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "talkercaps",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "listenersinks",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "listenercaps",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "controllercaps",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "availableidx",
        kind: FieldKind::U32,
    },
];

/// Parses a `avdeccacmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_avdeccacmp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Avdeccacmp, "avdeccacmp", FIELDS, input)
}

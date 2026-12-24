//! Cisco Group Management Protocol (CGMP) (`cgmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cgmp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cgmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "join",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "leave",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "gda",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "usa",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "gda2",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "usa2",
        kind: FieldKind::Mac,
    },
];

/// Parses a `cgmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cgmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cgmp, "cgmp", FIELDS, input)
}

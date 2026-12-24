//! Java Remote Method Invocation (JRMI) (`rmi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rmi` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rmi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rmiver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rmiproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "streamproto",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "singleop",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "multiplex",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgop",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "endpoint",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "endport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sermagic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "server",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "objid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "serdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rmi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rmi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rmi, "rmi", FIELDS, input)
}

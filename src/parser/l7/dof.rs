//! OpenDOF Protocol Stack (`dof`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dof` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dof`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flagpresent",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "dnpversion",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dnpflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dnpseq",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcdnpport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstdnpport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dppversion",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padding",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dof` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dof_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dof, "dof", FIELDS, input)
}

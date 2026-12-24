//! DCE Registry Server PGO (RS_PGO) (`rspgo`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rspgo` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rspgo`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ifuuid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ifver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opnum",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags2",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "actid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "objid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "stubhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rspgo` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rspgo_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rspgo, "rspgo", FIELDS, input)
}

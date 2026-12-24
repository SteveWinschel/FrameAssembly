//! Digital Object Identifier Resolution Protocol (`doirp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `doirp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `doirp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "majver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgflags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "respcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opflag",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "siteinfover",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `doirp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_doirp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Doirp, "doirp", FIELDS, input)
}

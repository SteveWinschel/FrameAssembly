//! AppleTalk LLAP / EtherTalk Wrapper (0x809B) (`llap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `llap` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `llap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dstnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcnode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "llaptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ddplen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ddptype",
        kind: FieldKind::U8,
    },
];

/// Parses a `llap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_llap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Llap, "llap", FIELDS, input)
}

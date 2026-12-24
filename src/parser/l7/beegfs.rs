//! BeeGFS NetMessage Protocol (`beegfs`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `beegfs` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `beegfs`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "targetid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protomaj",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sequence",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `beegfs` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_beegfs_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Beegfs, "beegfs", FIELDS, input)
}

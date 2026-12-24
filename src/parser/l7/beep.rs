//! Blocks Extensible Exchange Protocol (BEEP) (`beep`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `beep` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `beep`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "more",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "size",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ansno",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "windowsize",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mime",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `beep` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_beep_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Beep, "beep", FIELDS, input)
}

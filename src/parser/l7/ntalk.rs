//! BSD New Talk (ntalk) Control Protocol (`ntalk`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ntalk` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ntalk`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "talkver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "answer",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "idnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ansaddr",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "ctladdr",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "luser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ruser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rtty",
        kind: FieldKind::Str,
    },
];

/// Parses a `ntalk` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ntalk_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ntalk, "ntalk", FIELDS, input)
}

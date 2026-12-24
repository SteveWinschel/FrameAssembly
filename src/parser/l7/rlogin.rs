//! BSD Remote Login Protocol (rlogin) (`rlogin`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rlogin` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rlogin`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "clientuser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serveruser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "termtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "termspeed",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "controlmsg",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rows",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cols",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "xpixel",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ypixel",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rawdata",
        kind: FieldKind::Str,
    },
];

/// Parses a `rlogin` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rlogin_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rlogin, "rlogin", FIELDS, input)
}

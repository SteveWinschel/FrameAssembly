//! Android Debug Bridge Transport Protocol (`adb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `adb` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `adb`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "arg0",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "arg1",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "datacrc",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
];

/// Parses a `adb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_adb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Adb, "adb", FIELDS, input)
}

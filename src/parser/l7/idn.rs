//! ILDA Digital Network (`idn`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `idn` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `idn`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sequence",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "totalsize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "chunktype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serviceid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "servicemode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "unitname",
        kind: FieldKind::Str,
    },
];

/// Parses a `idn` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_idn_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Idn, "idn", FIELDS, input)
}

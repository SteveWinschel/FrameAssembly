//! IEX-TP Market Data Transport Protocol (`iexdeep`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iexdeep` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iexdeep`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protocolid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "channelid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgcount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "streamoffset",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "firstseq",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "sendtime",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `iexdeep` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iexdeep_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iexdeep, "iexdeep", FIELDS, input)
}

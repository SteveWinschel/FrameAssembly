//! MMDVM Homebrew DMR Protocol (`dmrd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dmrd` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dmrd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rptrid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bits",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ber",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rssi",
        kind: FieldKind::U8,
    },
];

/// Parses a `dmrd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dmrd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dmrd, "dmrd", FIELDS, input)
}

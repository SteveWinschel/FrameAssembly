//! RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtcfg` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtcfg`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rtdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rtcfg` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtcfg_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtcfg, "rtcfg", FIELDS, input)
}

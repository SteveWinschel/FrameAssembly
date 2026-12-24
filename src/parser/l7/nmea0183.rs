//! NMEA 0183 Marine GPS/Navigation (`nmea0183`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nmea0183` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nmea0183`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "talker",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sentence",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fields",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::Str,
    },
];

/// Parses a `nmea0183` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nmea0183_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nmea0183, "nmea0183", FIELDS, input)
}

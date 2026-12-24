//! RFtap Radio Metadata Encapsulation (`rftap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rftap` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rftap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hdrlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dlt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "freq",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "nomfreq",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "freqofs",
        kind: FieldKind::I64,
    },
    FieldSpec {
        name: "power",
        kind: FieldKind::F32Bits,
    },
    FieldSpec {
        name: "noise",
        kind: FieldKind::F32Bits,
    },
    FieldSpec {
        name: "snr",
        kind: FieldKind::F32Bits,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `rftap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rftap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rftap, "rftap", FIELDS, input)
}

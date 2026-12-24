//! OpenPGP HTTP Keyserver Protocol (HKP) (`hkp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hkp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hkp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "op",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "search",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "options",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "fingerprint",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "keytext",
        kind: FieldKind::Str,
    },
];

/// Parses a `hkp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hkp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hkp, "hkp", FIELDS, input)
}

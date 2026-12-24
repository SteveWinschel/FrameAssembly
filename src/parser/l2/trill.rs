//! IETF TRILL (Transparent Interconnection of Lots of Links) (`trill`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `trill` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `trill`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "multidest",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "optlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hopcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "egressnick",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ingressnick",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "chb",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ce2e",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "innersrcmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "innerdstmac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "cvlan",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "innerethertype",
        kind: FieldKind::U16,
    },
];

/// Parses a `trill` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_trill_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Trill, "trill", FIELDS, input)
}

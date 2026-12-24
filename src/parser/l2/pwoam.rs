//! MPLS Pseudowire OAM (RFC 6478) (`pwoam`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pwoam` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pwoam`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "refreshtimer",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "totaltlvlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "oamflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U32,
    },
];

/// Parses a `pwoam` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pwoam_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pwoam, "pwoam", FIELDS, input)
}

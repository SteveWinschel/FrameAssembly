//! CCSDS Space Packet Protocol (`ccsds`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ccsds` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ccsds`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sechdrflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "apid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqcount",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ccsds` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ccsds_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ccsds, "ccsds", FIELDS, input)
}

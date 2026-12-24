//! Ettus USRP Hardware Driver (UHD Control) (`uhd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `uhd` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `uhd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "id",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ipaddr",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `uhd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_uhd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Uhd, "uhd", FIELDS, input)
}

//! CORBA Unreliable Multicast GIOP (MIOP) (`miop`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `miop` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `miop`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "numpkts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "uniqueid",
        kind: FieldKind::Str,
    },
];

/// Parses a `miop` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_miop_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Miop, "miop", FIELDS, input)
}

//! MANET Generalized Packet Format (RFC 5498/5444) (`manet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `manet` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `manet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pktseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tlvdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `manet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_manet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Manet, "manet", FIELDS, input)
}

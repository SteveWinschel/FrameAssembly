//! RFC 5444 PacketBB (MANET Generalized Packet/Message Format) (`packetbb`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `packetbb` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `packetbb`.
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
        name: "hasseq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "pktseq",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "addrlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hasorigin",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "originip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tlvlen",
        kind: FieldKind::U16,
    },
];

/// Parses a `packetbb` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_packetbb_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Packetbb, "packetbb", FIELDS, input)
}

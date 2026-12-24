//! IDPR Control Message Transport Protocol (`idprcmtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `idprcmtp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `idprcmtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "acknum32",
        kind: FieldKind::U32,
    },
];

/// Parses a `idprcmtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_idprcmtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Idprcmtp, "idprcmtp", FIELDS, input)
}

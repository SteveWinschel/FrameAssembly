//! eDonkey2000 / eMule P2P Protocol (`edonkey`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `edonkey` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `edonkey`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "edproto",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "userhash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "clientid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "clientport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "filehash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "nick",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "query",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "filename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serverip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "serverport",
        kind: FieldKind::U16,
    },
];

/// Parses a `edonkey` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_edonkey_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Edonkey, "edonkey", FIELDS, input)
}

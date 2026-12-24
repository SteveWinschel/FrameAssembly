//! Nostr Relay Protocol (NIP-01) (`nostr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nostr` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nostr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "eventid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pubkey",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "kind",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "content",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "filter",
        kind: FieldKind::Str,
    },
];

/// Parses a `nostr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nostr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nostr, "nostr", FIELDS, input)
}

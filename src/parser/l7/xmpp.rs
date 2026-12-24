//! Extensible Messaging and Presence Protocol (XMPP) (`xmpp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `xmpp` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `xmpp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "stanza",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "xmlns",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jidto",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jidfrom",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "stanzaid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "stanzatype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "xmppver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "xmllang",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "bodytext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subject",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "show",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "statustext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "saslmech",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "saslblob",
        kind: FieldKind::Str,
    },
];

/// Parses a `xmpp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_xmpp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Xmpp, "xmpp", FIELDS, input)
}

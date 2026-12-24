//! RFC 9052 CBOR Object Signing and Encryption (COSE over HTTP `application/cose`) (`cose`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cose` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cose`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "alg",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "payloadbytes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "sig",
        kind: FieldKind::Hex,
    },
];

/// Parses a `cose` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cose_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cose, "cose", FIELDS, input)
}

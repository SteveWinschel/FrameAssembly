//! PacketCable MTA FQDN Exchange (`pktcmtafqdn`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pktcmtafqdn` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pktcmtafqdn`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "apptag",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "apreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aprep",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "fqdn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "realm",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mtaip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "mtamac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "corrid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "krbbytes",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msgver",
        kind: FieldKind::U8,
    },
];

/// Parses a `pktcmtafqdn` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pktcmtafqdn_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pktcmtafqdn, "pktcmtafqdn", FIELDS, input)
}

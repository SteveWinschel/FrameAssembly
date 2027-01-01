//! Zero-copy lexical analyzer and token specification for the FrameAssembly language.
//!
//! Built on [`logos`] for structural punctuation, arrows, literals, and identifiers, paired
//! with binary-search resolution over `keywords::BUILTIN_KEYWORDS` for all strict-lowercase
//! `[a-z0-9]+` structural, duration, modifier, and protocol keywords across all 1,175 native
//! L2-L7 protocols.

use logos::Logos;

pub(crate) mod keywords;

/// Represents all lexical tokens recognized by the FrameAssembly DSL.
///
/// The lexer ignores whitespace, UTF-8 BOM, and single-line `//` comments. All non-structural
/// built-in keywords collapse into [`Token::Kw`] so the enum stays compact (`36` variants) and
/// zero-copy (`Copy`).
///
/// # Examples
/// ```
/// use frameassembly::lexer::Token;
///
/// let token = Token::Host;
/// assert_eq!(token, Token::Host);
/// ```
#[non_exhaustive]
#[derive(Logos, Debug, PartialEq, Clone, Copy)]
#[logos(skip r"[ \t\r\n\f\u{feff}]+")]
#[logos(skip r"//[^\r\n]*")]
pub enum Token<'a> {
    /// `host`
    Host,
    /// `flow`
    Flow,
    /// `capture`
    Capture,
    /// `copies`
    Copies,
    /// `iterations`
    Iterations,
    /// `ip`
    Ip,
    /// `mac`
    Mac,
    /// `wait`
    Wait,
    /// `transport`
    Transport,
    /// `payload`
    Payload,
    /// `hexpayload`
    HexPayload,
    /// `comment`
    Comment,
    /// `null` or `nullval`
    NullVal,
    /// Nanosecond duration suffix (`ns`).
    Ns,
    /// Microsecond duration suffix (`us`).
    Us,
    /// Millisecond duration suffix (`ms`).
    Ms,
    /// Second duration suffix (`s`).
    S,
    /// Minute duration suffix (`m`).
    M,
    /// Hour duration suffix (`h`).
    H,
    /// Day duration suffix (`d`).
    D,
    /// `->`
    #[token("->")]
    RightArrow,
    /// `<-`
    #[token("<-")]
    LeftArrow,
    /// `{`
    #[token("{")]
    LBrace,
    /// `}`
    #[token("}")]
    RBrace,
    /// `(`
    #[token("(")]
    LParen,
    /// `)`
    #[token(")")]
    RParen,
    /// `,`
    #[token(",")]
    Comma,
    /// `..` inclusive range operator.
    #[token("..")]
    DotDot,
    /// `/` CIDR prefix separator (`/*` and `*/` are rejected as unsupported block comments).
    #[token("/")]
    #[regex(r"/\*|\*/", reject_block_comment)]
    Slash,
    /// Strict-lowercase `[a-z0-9]+` built-in protocol, modifier, or value keyword.
    Kw(&'a str),
    /// User-defined identifier (allows uppercase, `_`, and internal `-`, stopping before `->`).
    #[regex(r"[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*", priority = 1)]
    Ident(&'a str),
    /// String literal
    #[token("\"", lex_string_lit)]
    StringLit(&'a str),
    /// IPv4/IPv6 address
    #[allow(
        clippy::duplicated_attributes,
        reason = "logos requires one regex attribute per literal IP pattern"
    )]
    #[regex(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", priority = 5)]
    #[regex(
        r"::[0-9a-fA-F:]*(\.[0-9a-fA-F:]+)*|[0-9a-fA-F]{1,4}:[0-9a-fA-F]*:[0-9a-fA-F:]*(\.[0-9a-fA-F:]+)*",
        priority = 2
    )]
    IpAddress(&'a str),
    /// MAC address
    #[allow(
        clippy::duplicated_attributes,
        reason = "logos requires one regex attribute per literal MAC format"
    )]
    #[regex(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", priority = 6)]
    #[regex(r"([0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}", priority = 6)]
    #[regex(r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}", priority = 6)]
    MacAddress(&'a str),
    /// SNMP OID
    #[regex(r"\.?[0-9]+(\.[0-9]+)*", priority = 3)]
    OidStr(&'a str),
    /// Numeric literal (supports decimal and signed/unsigned hex integers)
    #[regex(r"-?([0-9]+|0[xX][0-9a-fA-F]+)", priority = 4)]
    Number(&'a str),
}

impl<'a> Token<'a> {
    /// Returns the lowercase keyword string if this token is a built-in keyword variant.
    #[inline]
    #[must_use]
    pub const fn as_keyword(self) -> Option<&'a str> {
        match self {
            Self::Kw(kw) => Some(kw),
            Self::Host => Some("host"),
            Self::Flow => Some("flow"),
            Self::Capture => Some("capture"),
            Self::Copies => Some("copies"),
            Self::Iterations => Some("iterations"),
            Self::Ip => Some("ip"),
            Self::Mac => Some("mac"),
            Self::Wait => Some("wait"),
            Self::Transport => Some("transport"),
            Self::Payload => Some("payload"),
            Self::HexPayload => Some("hexpayload"),
            Self::Comment => Some("comment"),
            Self::NullVal => Some("nullval"),
            Self::Ns => Some("ns"),
            Self::Us => Some("us"),
            Self::Ms => Some("ms"),
            Self::S => Some("s"),
            Self::M => Some("m"),
            Self::H => Some("h"),
            Self::D => Some("d"),
            _ => None,
        }
    }

    /// Returns `true` when this token represents any built-in keyword variant.
    #[inline]
    #[must_use]
    pub const fn is_keyword(self) -> bool {
        self.as_keyword().is_some()
    }
}

/// Rejects 2-byte `/*` and `*/` block-comment delimiters so they emit explicit `LexError`s
/// instead of being split around `Token::Slash`.
fn reject_block_comment<'a>(_lex: &mut logos::Lexer<'a, Token<'a>>) -> Option<()> {
    None
}

/// Scans a double-quoted `.frasm` string literal iteratively without recursive `logos` DFA frames.
fn lex_string_lit<'a>(lex: &mut logos::Lexer<'a, Token<'a>>) -> Option<&'a str> {
    let rem = lex.remainder().as_bytes();
    let mut i = 0usize;
    while i < rem.len() {
        match rem[i] {
            b'"' => {
                lex.bump(i + 1);
                return Some(lex.slice());
            }
            b'\\' if i + 1 < rem.len() && !matches!(rem[i + 1], b'\r' | b'\n') => i += 2,
            b'\r' | b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

/// Expands a single-byte lexer failure span for multi-character constructs (`/*`, `"..."`, `<--`, `-->`, `=>`, `/24`, `/path`, `'...'`, `“...”`, NBSP/ZWSP).
fn expand_lex_error_span(input: &str, span: std::ops::Range<usize>) -> (usize, usize) {
    let start = span.start.min(input.len());
    let rest = &input[start..];
    let bytes = rest.as_bytes();
    if bytes.first() == Some(&b'-')
        && start >= 2
        && input.as_bytes().get(start - 2..start) == Some(b"<-".as_slice())
    {
        return (start - 2, 3);
    }
    if bytes.first() == Some(&b'=')
        && start >= 2
        && input.as_bytes().get(start - 2..start) == Some(b"..".as_slice())
    {
        return (start - 2, 3);
    }
    let len = if bytes.starts_with(b"-->") {
        3
    } else if bytes.starts_with(b"=>") || bytes.starts_with(b"/*") || bytes.starts_with(b"*/") {
        2
    } else if bytes.first() == Some(&b'"') {
        rest.split(['\r', '\n']).next().unwrap_or(rest).len().max(1)
    } else if bytes.first() == Some(&b'/') && bytes.get(1).is_some_and(|byte| byte.is_ascii_digit())
    {
        1 + bytes[1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    } else if bytes.first() == Some(&b'/')
        && bytes.get(1).is_some_and(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'*' | b'/' | b'}' | b')')
        })
    {
        bytes
            .iter()
            .take_while(|byte| {
                byte.is_ascii_graphic() && !matches!(byte, b'{' | b'}' | b'(' | b')' | b',')
            })
            .count()
    } else if bytes.first() == Some(&b'\'') {
        let line_rest = rest.split(['\r', '\n']).next().unwrap_or(rest);
        if let Some(close_offset) = line_rest.get(1..).and_then(|slice| slice.find('\'')) {
            close_offset + 2
        } else {
            span.end.saturating_sub(span.start).max(1)
        }
    } else if let Some(first_char) = rest.chars().next() {
        let line_rest = rest.split(['\r', '\n']).next().unwrap_or(rest);
        let after_first = &line_rest[first_char.len_utf8()..];
        let close_quote = match first_char {
            '\u{201c}' => Some('\u{201d}'),
            '\u{2018}' => Some('\u{2019}'),
            _ => None,
        };
        if let Some(closing_quote) = close_quote
            && let Some(close_offset) = after_first.find(closing_quote)
        {
            first_char.len_utf8() + close_offset + closing_quote.len_utf8()
        } else {
            span.end
                .saturating_sub(span.start)
                .max(first_char.len_utf8())
        }
    } else {
        span.end.saturating_sub(span.start).max(1)
    };
    (start, len)
}

/// Applies the logos trailing-`-` rewind guard so `client->server` splits cleanly into
/// `Token::Ident("client")` followed by `Token::RightArrow`.
#[inline]
fn rewind_trailing_hyphen<'a>(
    input: &'a str,
    token: Token<'a>,
    abs_start: usize,
    abs_end: usize,
) -> Option<(Token<'a>, usize, &'a str)> {
    if abs_end > abs_start
        && !matches!(token, Token::LeftArrow | Token::StringLit(_))
        && input.as_bytes()[abs_end - 1] == b'-'
    {
        let new_end = abs_end - 1;
        let slice = &input[abs_start..new_end];
        let rewound = match token {
            Token::Ident(_) => keywords::resolve_keyword(slice).unwrap_or(Token::Ident(slice)),
            Token::MacAddress(_) => Token::MacAddress(slice),
            Token::IpAddress(_) => Token::IpAddress(slice),
            Token::OidStr(_) => Token::OidStr(slice),
            Token::Number(_) => Token::Number(slice),
            other => other,
        };
        Some((rewound, new_end, slice))
    } else {
        None
    }
}

/// Lexes an input string into a sequence of tokens and their source spans.
///
/// # Examples
/// ```
/// use frameassembly::lexer::lex;
///
/// let input = "host example { ip 10.0.0.1 }";
/// let tokens = lex(input).unwrap();
/// assert_eq!(tokens.len(), 6);
/// ```
///
/// # Errors
/// Returns a `CompilerError::LexError` if an unrecognized sequence of characters is encountered.
pub fn lex<'a>(
    input: &'a str,
) -> Result<alloc::vec::Vec<(Token<'a>, std::ops::Range<usize>)>, crate::error::CompilerError> {
    let mut base = 0usize;
    let mut lexer = Token::lexer(input);
    let mut tokens = alloc::vec::Vec::with_capacity(input.len() / 6);
    while let Some(token_result) = lexer.next() {
        let local_span = lexer.span();
        let abs_start = base + local_span.start;
        let abs_end = base + local_span.end;
        match token_result {
            Ok(token) => {
                if let Some((rewound, new_end, _)) =
                    rewind_trailing_hyphen(input, token, abs_start, abs_end)
                {
                    tokens.push((rewound, abs_start..new_end));
                    base = new_end;
                    lexer = Token::lexer(&input[base..]);
                } else {
                    let resolved = match token {
                        Token::Ident(slice) => {
                            keywords::resolve_keyword(slice).unwrap_or(Token::Ident(slice))
                        }
                        other => other,
                    };
                    tokens.push((resolved, abs_start..abs_end));
                }
            }
            Err(_) => {
                return Err(crate::error::CompilerError::LexError {
                    src: input.to_string(),
                    span: expand_lex_error_span(input, abs_start..abs_end),
                });
            }
        }
    }
    Ok(tokens)
}

/// Spanned lexical token paired with its byte range and zero-copy source slice.
pub type SpannedSliceToken<'a> = (Token<'a>, core::ops::Range<usize>, &'a str);

/// Iterates over resolved tokens with byte spans (skipping lex errors), promoting lowercase
/// built-in keywords via [`keywords::resolve_keyword`].
pub(crate) fn lex_tokens_with_spans<'a>(
    input: &'a str,
) -> impl Iterator<Item = (Token<'a>, core::ops::Range<usize>)> {
    let mut lexer = Token::lexer(input);
    core::iter::from_fn(move || {
        loop {
            match lexer.next()? {
                Ok(tok) => {
                    let span = lexer.span();
                    let resolved = match tok {
                        Token::Ident(slice) => {
                            keywords::resolve_keyword(slice).unwrap_or(Token::Ident(slice))
                        }
                        other => other,
                    };
                    return Some((resolved, span));
                }
                Err(_) => continue,
            }
        }
    })
}

/// Iterates over resolved tokens (skipping lex errors), promoting lowercase built-in keywords
/// via [`keywords::resolve_keyword`].
pub(crate) fn lex_tokens<'a>(input: &'a str) -> impl Iterator<Item = Token<'a>> {
    lex_tokens_with_spans(input).map(|(tok, _)| tok)
}

/// Lexes an input string into `(Token, Range<usize>, &str)` triples in a single pre-sized pass.
pub(crate) fn lex_with_slices<'a>(
    input: &'a str,
) -> Result<alloc::vec::Vec<SpannedSliceToken<'a>>, crate::error::CompilerError> {
    let mut base = 0usize;
    let mut lexer = Token::lexer(input);
    let mut tokens = alloc::vec::Vec::with_capacity(input.len() / 6);
    while let Some(token_result) = lexer.next() {
        let local_span = lexer.span();
        let abs_start = base + local_span.start;
        let abs_end = base + local_span.end;
        match token_result {
            Ok(token) => {
                if let Some((rewound, new_end, slice)) =
                    rewind_trailing_hyphen(input, token, abs_start, abs_end)
                {
                    tokens.push((rewound, abs_start..new_end, slice));
                    base = new_end;
                    lexer = Token::lexer(&input[base..]);
                } else {
                    let slice = &input[abs_start..abs_end];
                    let resolved = match token {
                        Token::Ident(_) => keywords::resolve_keyword(slice).unwrap_or(token),
                        other => other,
                    };
                    tokens.push((resolved, abs_start..abs_end, slice));
                }
            }
            Err(_) => {
                return Err(crate::error::CompilerError::LexError {
                    src: input.to_string(),
                    span: expand_lex_error_span(input, abs_start..abs_end),
                });
            }
        }
    }
    Ok(tokens)
}

/// Checks whether normalizing `raw` to ASCII lowercase with `'_'` and `'-'` stripped matches a
/// built-in FrameAssembly keyword (returning `Some(kw)` when `raw != kw`).
pub(crate) fn suggest_normalized_keyword(raw: &str) -> Option<alloc::string::String> {
    if raw.is_empty() {
        return None;
    }
    let normalized: alloc::string::String = raw
        .chars()
        .filter(|&ch| ch != '_' && ch != '-')
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    if normalized.is_empty() || normalized == raw {
        return None;
    }
    if !normalized.as_bytes()[0].is_ascii_lowercase()
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        return None;
    }
    keywords::is_builtin_keyword(&normalized).then_some(normalized)
}

#[cfg(test)]
mod tests;

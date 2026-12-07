//! Recursive GNU linker script detector, parser, and `=/...` sysroot-rooted rewriter.

use std::fmt::Write as _;

/// Maximum accepted GNU linker script size (256 KiB).
pub const MAX_LINKER_SCRIPT_BYTES: usize = 256 * 1024;

/// Maximum `AS_NEEDED(...)` nesting depth allowed inside `GROUP(...)` / `INPUT(...)`.
const MAX_AS_NEEDED_DEPTH: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum LinkerScriptError {
    #[error("not a GNU linker script")]
    NotALinkerScript,
    #[error("linker script exceeds size cap ({0} bytes)")]
    TooLarge(usize),
    #[error("unsupported linker script directive: {0}")]
    UnsupportedDirective(String),
    #[error("malformed linker script syntax: {0}")]
    Syntax(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptItem {
    /// A file path or bare filename referenced inside `GROUP(...)` / `INPUT(...)` / `AS_NEEDED(...)`
    /// (e.g. `"/usr/lib/x86_64-linux-gnu/libc.so.6"` or `"libgcc_s.so.1"`).
    File(String),
    /// A `-l<name>` library reference (e.g. `"-lgcc"` inside Ubuntu's `libgcc_s.so`).
    LibFlag(String),
    /// Nested `AS_NEEDED ( ... )` group.
    AsNeeded(Vec<ScriptItem>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLinkerScript {
    /// Optional `OUTPUT_FORMAT(...)` arguments (preserved verbatim when re-emitting).
    pub output_format: Option<Vec<String>>,
    /// Ordered list of top-level `GROUP(...)` / `INPUT(...)` directives (`is_group`, items).
    pub directives: Vec<(bool /* is_group */, Vec<ScriptItem>)>,
}

/// Fast heuristic check: returns `true` when `bytes` does NOT start with `\x7fELF`, `!<arch>\n`,
/// or `!<thin>\n`, is `<= MAX_LINKER_SCRIPT_BYTES`, is valid UTF-8, and contains a `GROUP` or
/// `INPUT` keyword.
pub fn looks_like_gnu_linker_script(bytes: &[u8]) -> bool {
    if has_binary_magic(bytes) || bytes.len() > MAX_LINKER_SCRIPT_BYTES {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    contains_keyword(text, "GROUP") || contains_keyword(text, "INPUT")
}

/// Parses a GNU linker script supporting non-nested `/* ... */` block comments (ending at the
/// first `*/`, matching GNU ld `ldlex.l`), `# ...` line comments (ignored inside `"..."`),
/// quoted strings `"..."`, optional `;` separators, `OUTPUT_FORMAT(...)` (1 or 3 comma-separated
/// arguments), `GROUP(...)`, `INPUT(...)`, and nested `AS_NEEDED(...)` (recursion depth `<= 16`).
pub fn parse_gnu_linker_script(bytes: &[u8]) -> Result<ParsedLinkerScript, LinkerScriptError> {
    if has_binary_magic(bytes) {
        return Err(LinkerScriptError::NotALinkerScript);
    }
    if bytes.len() > MAX_LINKER_SCRIPT_BYTES {
        return Err(LinkerScriptError::TooLarge(bytes.len()));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| LinkerScriptError::NotALinkerScript)?;
    let mut parser = Parser {
        lexer: Lexer {
            text,
            pos: 0,
            peeked: None,
        },
    };
    let mut output_format = None;
    let mut directives = Vec::new();

    while let Some(tok) = parser.lexer.next_token()? {
        match tok {
            Token::Semicolon => {}
            Token::Word(ref w) if w == "OUTPUT_FORMAT" => {
                output_format = Some(parser.parse_output_format()?);
            }
            Token::Word(ref w) if w == "GROUP" || w == "INPUT" => {
                let is_group = w == "GROUP";
                parser.expect_lparen(w)?;
                let items = parser.parse_item_list(0)?;
                directives.push((is_group, items));
            }
            Token::Word(w) => {
                return Err(LinkerScriptError::UnsupportedDirective(w));
            }
            other => {
                return Err(LinkerScriptError::Syntax(format!(
                    "unexpected top-level token: {}",
                    other.describe()
                )));
            }
        }
    }

    if directives.is_empty() {
        return Err(LinkerScriptError::NotALinkerScript);
    }

    Ok(ParsedLinkerScript {
        output_format,
        directives,
    })
}

/// Rewrites every `ScriptItem::File(path)` using `rewrite_file` (typically mapping into
/// `=/lib/<basename>` or `=/ext/<idx>/<basename>`) and every `ScriptItem::LibFlag(flag)`
/// using `rewrite_lib` (typically keeping `-lgcc` intact or rewriting to `=/lib/libgcc.a`),
/// quoting any rewritten token containing whitespace or script delimiters (`(`, `)`, `,`, `;`, `#`,
/// or `"/*"` — and for `ScriptItem::File`, also empty tokens, leading `'-'`, or `"AS_NEEDED"` so
/// parse-rewrite round-trips stay exact; note GNU `ld`/`ld.lld` `"..."` strings do not support `\"`
/// escapes, so callers must not emit embedded `"`), and emitting a canonical ASCII GNU linker script
/// compatible with `ld.lld --sysroot=...`.
pub fn rewrite_gnu_linker_script<F, L, E>(
    parsed: &ParsedLinkerScript,
    mut rewrite_file: F,
    mut rewrite_lib: L,
) -> Result<String, E>
where
    F: FnMut(&str) -> Result<String, E>,
    L: FnMut(&str) -> Result<String, E>,
{
    let mut out = String::new();

    if let Some(args) = &parsed.output_format
        && !args.is_empty()
    {
        out.push_str("OUTPUT_FORMAT ( ");
        for (idx, arg) in args.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            write_formatted_token(&mut out, arg, false);
        }
        out.push_str(" )\n");
    }

    for (is_group, items) in &parsed.directives {
        let kw = if *is_group { "GROUP" } else { "INPUT" };
        let _ = write!(out, "{kw} ( ");
        write_items(&mut out, items, &mut rewrite_file, &mut rewrite_lib)?;
        out.push_str(" )\n");
    }

    Ok(out)
}

fn has_binary_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"!<arch>\n")
        || bytes.starts_with(b"!<thin>\n")
}

fn contains_keyword(text: &str, kw: &str) -> bool {
    let bytes = text.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find(kw) {
        let idx = start + rel;
        let end = idx + kw_bytes.len();
        let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_unquoted_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '+' | ':' | '=' | '_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    Comma,
    Semicolon,
    Word(String),
    Quoted(String),
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Token::LParen => "'('".to_string(),
            Token::RParen => "')'".to_string(),
            Token::Comma => "','".to_string(),
            Token::Semicolon => "';'".to_string(),
            Token::Word(w) => format!("{w:?}"),
            Token::Quoted(q) => format!("\"{q}\""),
        }
    }
}

struct Lexer<'a> {
    text: &'a str,
    pos: usize,
    peeked: Option<Token>,
}

impl<'a> Lexer<'a> {
    fn peek(&mut self) -> Result<Option<&Token>, LinkerScriptError> {
        if self.peeked.is_none() {
            self.peeked = self.read_next_token()?;
        }
        Ok(self.peeked.as_ref())
    }

    fn next_token(&mut self) -> Result<Option<Token>, LinkerScriptError> {
        if let Some(tok) = self.peeked.take() {
            return Ok(Some(tok));
        }
        self.read_next_token()
    }

    fn read_next_token(&mut self) -> Result<Option<Token>, LinkerScriptError> {
        let bytes = self.text.as_bytes();

        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if bytes[self.pos..].starts_with(b"/*") {
                let Some(end_rel) = self.text[self.pos + 2..].find("*/") else {
                    return Err(LinkerScriptError::Syntax(
                        "unterminated '/*' block comment".to_string(),
                    ));
                };
                self.pos += 2 + end_rel + 2;
                continue;
            }
            if b == b'#' {
                match self.text[self.pos..].find('\n') {
                    Some(nl) => self.pos += nl + 1,
                    None => self.pos = bytes.len(),
                }
                continue;
            }
            match b {
                b'(' => {
                    self.pos += 1;
                    return Ok(Some(Token::LParen));
                }
                b')' => {
                    self.pos += 1;
                    return Ok(Some(Token::RParen));
                }
                b',' => {
                    self.pos += 1;
                    return Ok(Some(Token::Comma));
                }
                b';' => {
                    self.pos += 1;
                    return Ok(Some(Token::Semicolon));
                }
                b'"' => {
                    let Some(end_rel) = self.text[self.pos + 1..].find('"') else {
                        return Err(LinkerScriptError::Syntax(
                            "unterminated quoted string".to_string(),
                        ));
                    };
                    let quoted = &self.text[self.pos + 1..self.pos + 1 + end_rel];
                    self.pos += 1 + end_rel + 1;
                    return Ok(Some(Token::Quoted(quoted.to_string())));
                }
                _ => {
                    let start = self.pos;
                    while self.pos < bytes.len() {
                        if bytes[self.pos..].starts_with(b"/*") {
                            break;
                        }
                        let ch = self.text[self.pos..].chars().next().unwrap();
                        if is_unquoted_token_char(ch) {
                            self.pos += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    if self.pos == start {
                        let bad = self.text[start..].chars().next().unwrap();
                        return Err(LinkerScriptError::Syntax(format!(
                            "unexpected character {bad:?}"
                        )));
                    }
                    return Ok(Some(Token::Word(self.text[start..self.pos].to_string())));
                }
            }
        }

        Ok(None)
    }
}

struct Parser<'a> {
    lexer: Lexer<'a>,
}

impl<'a> Parser<'a> {
    fn expect_lparen(&mut self, context: &str) -> Result<(), LinkerScriptError> {
        match self.lexer.next_token()? {
            Some(Token::LParen) => Ok(()),
            Some(other) => Err(LinkerScriptError::Syntax(format!(
                "expected '(' after {context}, got {}",
                other.describe()
            ))),
            None => Err(LinkerScriptError::Syntax(format!(
                "expected '(' after {context}, got end of file"
            ))),
        }
    }

    fn parse_output_format(&mut self) -> Result<Vec<String>, LinkerScriptError> {
        self.expect_lparen("OUTPUT_FORMAT")?;
        let mut args = vec![self.expect_format_arg()?];

        match self.lexer.next_token()? {
            Some(Token::RParen) => Ok(args),
            Some(Token::Comma) => {
                args.push(self.expect_format_arg()?);
                match self.lexer.next_token()? {
                    Some(Token::Comma) => {}
                    Some(other) => {
                        return Err(LinkerScriptError::Syntax(format!(
                            "expected ',' in 3-argument OUTPUT_FORMAT, got {}",
                            other.describe()
                        )));
                    }
                    None => {
                        return Err(LinkerScriptError::Syntax(
                            "unterminated OUTPUT_FORMAT(...)".to_string(),
                        ));
                    }
                }
                args.push(self.expect_format_arg()?);
                match self.lexer.next_token()? {
                    Some(Token::RParen) => Ok(args),
                    Some(other) => Err(LinkerScriptError::Syntax(format!(
                        "expected ')' after OUTPUT_FORMAT arguments, got {}",
                        other.describe()
                    ))),
                    None => Err(LinkerScriptError::Syntax(
                        "unterminated OUTPUT_FORMAT(...)".to_string(),
                    )),
                }
            }
            Some(other) => Err(LinkerScriptError::Syntax(format!(
                "expected ')' or ',' in OUTPUT_FORMAT, got {}",
                other.describe()
            ))),
            None => Err(LinkerScriptError::Syntax(
                "unterminated OUTPUT_FORMAT(...)".to_string(),
            )),
        }
    }

    fn expect_format_arg(&mut self) -> Result<String, LinkerScriptError> {
        match self.lexer.next_token()? {
            Some(Token::Word(w)) => Ok(w),
            Some(Token::Quoted(q)) if !q.is_empty() => Ok(q),
            Some(Token::Quoted(_)) => Err(LinkerScriptError::Syntax(
                "empty quoted argument in OUTPUT_FORMAT".to_string(),
            )),
            Some(other) => Err(LinkerScriptError::Syntax(format!(
                "expected format name in OUTPUT_FORMAT, got {}",
                other.describe()
            ))),
            None => Err(LinkerScriptError::Syntax(
                "unexpected end of file inside OUTPUT_FORMAT(...)".to_string(),
            )),
        }
    }

    fn parse_item_list(&mut self, depth: usize) -> Result<Vec<ScriptItem>, LinkerScriptError> {
        let mut items = Vec::new();
        let mut expect_item_after_comma = false;

        loop {
            match self.lexer.next_token()? {
                None => {
                    return Err(LinkerScriptError::Syntax(
                        "unterminated '(' in GROUP/INPUT/AS_NEEDED".to_string(),
                    ));
                }
                Some(Token::RParen) => {
                    if expect_item_after_comma {
                        return Err(LinkerScriptError::Syntax(
                            "trailing ',' before ')'".to_string(),
                        ));
                    }
                    if items.is_empty() {
                        return Err(LinkerScriptError::Syntax(
                            "empty GROUP/INPUT/AS_NEEDED list".to_string(),
                        ));
                    }
                    return Ok(items);
                }
                Some(Token::Comma) => {
                    if items.is_empty() || expect_item_after_comma {
                        return Err(LinkerScriptError::Syntax(
                            "unexpected ',' in GROUP/INPUT/AS_NEEDED".to_string(),
                        ));
                    }
                    expect_item_after_comma = true;
                }
                Some(Token::Quoted(path)) => {
                    items.push(ScriptItem::File(path));
                    expect_item_after_comma = false;
                }
                Some(Token::Word(word)) => {
                    if word == "AS_NEEDED" {
                        let next_depth = depth + 1;
                        if next_depth > MAX_AS_NEEDED_DEPTH {
                            return Err(LinkerScriptError::Syntax(format!(
                                "AS_NEEDED nesting depth exceeds {MAX_AS_NEEDED_DEPTH}"
                            )));
                        }
                        self.expect_lparen("AS_NEEDED")?;
                        let nested = self.parse_item_list(next_depth)?;
                        items.push(ScriptItem::AsNeeded(nested));
                    } else {
                        if matches!(self.lexer.peek()?, Some(Token::LParen)) {
                            return Err(LinkerScriptError::Syntax(format!(
                                "unexpected '(' after {word:?} inside item list"
                            )));
                        }
                        items.push(parse_unquoted_item(word)?);
                    }
                    expect_item_after_comma = false;
                }
                Some(other) => {
                    return Err(LinkerScriptError::Syntax(format!(
                        "unexpected token in GROUP/INPUT/AS_NEEDED: {}",
                        other.describe()
                    )));
                }
            }
        }
    }
}

fn parse_unquoted_item(word: String) -> Result<ScriptItem, LinkerScriptError> {
    if let Some(rest) = word.strip_prefix('-') {
        if let Some(lib) = rest.strip_prefix('l') {
            if lib.is_empty() || lib == ":" {
                return Err(LinkerScriptError::Syntax(format!(
                    "incomplete library flag: {word:?}"
                )));
            }
            return Ok(ScriptItem::LibFlag(word));
        }
        return Err(LinkerScriptError::Syntax(format!(
            "unsupported flag in linker script: {word:?}"
        )));
    }
    Ok(ScriptItem::File(word))
}

fn write_items<F, L, E>(
    out: &mut String,
    items: &[ScriptItem],
    rewrite_file: &mut F,
    rewrite_lib: &mut L,
) -> Result<(), E>
where
    F: FnMut(&str) -> Result<String, E>,
    L: FnMut(&str) -> Result<String, E>,
{
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        match item {
            ScriptItem::File(path) => {
                let rewritten = rewrite_file(path)?;
                write_formatted_token(out, &rewritten, true);
            }
            ScriptItem::LibFlag(flag) => {
                let rewritten = rewrite_lib(flag)?;
                write_formatted_token(out, &rewritten, false);
            }
            ScriptItem::AsNeeded(nested) => {
                out.push_str("AS_NEEDED ( ");
                write_items(out, nested, rewrite_file, rewrite_lib)?;
                out.push_str(" )");
            }
        }
    }
    Ok(())
}

fn needs_quoting(token: &str, is_file_item: bool) -> bool {
    if token.is_empty() || token.contains("/*") {
        return true;
    }
    if is_file_item && (token.starts_with('-') || token == "AS_NEEDED") {
        return true;
    }
    token.chars().any(|c| !is_unquoted_token_char(c))
}

fn write_formatted_token(out: &mut String, token: &str, is_file_item: bool) {
    if needs_quoting(token, is_file_item) {
        out.push('"');
        out.push_str(token);
        out.push('"');
    } else {
        out.push_str(token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn basename_to_sysroot(path: &str) -> Result<String, &'static str> {
        let name = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("missing basename")?;
        Ok(format!("=/lib/{name}"))
    }

    #[test]
    fn parse_and_rewrite_ubuntu_libc_libm_libgcc_scripts() {
        // 1. Ubuntu/Debian libc.so
        let libc_script = b"/* GNU ld script\n   Use the shared library, but some functions are only in\n   the static library, so try that secondarily.  */\nOUTPUT_FORMAT(elf64-x86-64)\nGROUP ( /usr/lib/x86_64-linux-gnu/libc.so.6 /usr/lib/x86_64-linux-gnu/libc_nonshared.a  AS_NEEDED ( /lib64/ld-linux-x86-64.so.2 ) )\n";
        assert!(looks_like_gnu_linker_script(libc_script));
        let parsed = parse_gnu_linker_script(libc_script).unwrap();
        assert_eq!(parsed.output_format, Some(vec!["elf64-x86-64".to_string()]));
        assert_eq!(
            parsed.directives,
            vec![(
                true,
                vec![
                    ScriptItem::File("/usr/lib/x86_64-linux-gnu/libc.so.6".to_string()),
                    ScriptItem::File("/usr/lib/x86_64-linux-gnu/libc_nonshared.a".to_string()),
                    ScriptItem::AsNeeded(vec![ScriptItem::File(
                        "/lib64/ld-linux-x86-64.so.2".to_string()
                    )]),
                ]
            )]
        );
        let rewritten =
            rewrite_gnu_linker_script(&parsed, basename_to_sysroot, |f| Ok(f.to_string())).unwrap();
        assert_eq!(
            rewritten,
            "OUTPUT_FORMAT ( elf64-x86-64 )\nGROUP ( =/lib/libc.so.6 =/lib/libc_nonshared.a AS_NEEDED ( =/lib/ld-linux-x86-64.so.2 ) )\n"
        );
        // Round-trip the rewritten script.
        let reparsed = parse_gnu_linker_script(rewritten.as_bytes()).unwrap();
        assert_eq!(
            reparsed.directives,
            vec![(
                true,
                vec![
                    ScriptItem::File("=/lib/libc.so.6".to_string()),
                    ScriptItem::File("=/lib/libc_nonshared.a".to_string()),
                    ScriptItem::AsNeeded(vec![ScriptItem::File(
                        "=/lib/ld-linux-x86-64.so.2".to_string()
                    )]),
                ]
            )]
        );

        // 2. libm.so
        let libm_script = b"/* GNU ld script */\nOUTPUT_FORMAT(elf64-x86-64)\nGROUP ( /usr/lib/x86_64-linux-gnu/libm.so.6 AS_NEEDED ( /usr/lib/x86_64-linux-gnu/libmvec.so.1 ) )\n";
        let parsed_m = parse_gnu_linker_script(libm_script).unwrap();
        let rewritten_m =
            rewrite_gnu_linker_script(&parsed_m, basename_to_sysroot, |f| Ok(f.to_string()))
                .unwrap();
        assert_eq!(
            rewritten_m,
            "OUTPUT_FORMAT ( elf64-x86-64 )\nGROUP ( =/lib/libm.so.6 AS_NEEDED ( =/lib/libmvec.so.1 ) )\n"
        );

        // 3. libgcc_s.so preserving -lgcc
        let libgcc_script = b"/* GNU ld script */\nGROUP ( libgcc_s.so.1 -lgcc )\n";
        let parsed_gcc = parse_gnu_linker_script(libgcc_script).unwrap();
        assert_eq!(
            parsed_gcc.directives,
            vec![(
                true,
                vec![
                    ScriptItem::File("libgcc_s.so.1".to_string()),
                    ScriptItem::LibFlag("-lgcc".to_string()),
                ]
            )]
        );
        let rewritten_gcc =
            rewrite_gnu_linker_script(&parsed_gcc, basename_to_sysroot, |f| Ok(f.to_string()))
                .unwrap();
        assert_eq!(rewritten_gcc, "GROUP ( =/lib/libgcc_s.so.1 -lgcc )\n");

        // 4. Quoted paths with spaces, commas, optional semicolons, INPUT(...), comments inside
        //    GROUP/AS_NEEDED, 3-arg OUTPUT_FORMAT, and round-trip edge cases.
        let complex = br#"
            # leading line comment
            OUTPUT_FORMAT("elf64-x86-64", "elf64-x86-64", "elf64-x86-64");
            INPUT (
                "/opt/my libs/libfoo.so.1", /* inline comment */
                AS_NEEDED ( /* inner comment */ -l:libbar.a, "AS_NEEDED", "" )
            );
        "#;
        assert!(looks_like_gnu_linker_script(complex));
        let parsed_complex = parse_gnu_linker_script(complex).unwrap();
        assert_eq!(
            parsed_complex.output_format,
            Some(vec![
                "elf64-x86-64".to_string(),
                "elf64-x86-64".to_string(),
                "elf64-x86-64".to_string(),
            ])
        );
        assert_eq!(
            parsed_complex.directives,
            vec![(
                false,
                vec![
                    ScriptItem::File("/opt/my libs/libfoo.so.1".to_string()),
                    ScriptItem::AsNeeded(vec![
                        ScriptItem::LibFlag("-l:libbar.a".to_string()),
                        ScriptItem::File("AS_NEEDED".to_string()),
                        ScriptItem::File(String::new()),
                    ]),
                ]
            )]
        );
        let rewritten_complex = rewrite_gnu_linker_script(
            &parsed_complex,
            |p| -> Result<String, ()> {
                if p.contains(' ') {
                    Ok("=/lib/libfoo bar.so".to_string())
                } else {
                    Ok(p.to_string())
                }
            },
            |f| Ok(f.to_string()),
        )
        .unwrap();
        assert_eq!(
            rewritten_complex,
            "OUTPUT_FORMAT ( elf64-x86-64, elf64-x86-64, elf64-x86-64 )\nINPUT ( \"=/lib/libfoo bar.so\" AS_NEEDED ( -l:libbar.a \"AS_NEEDED\" \"\" ) )\n"
        );
        let reparsed_complex = parse_gnu_linker_script(rewritten_complex.as_bytes()).unwrap();
        assert_eq!(
            reparsed_complex.directives,
            vec![(
                false,
                vec![
                    ScriptItem::File("=/lib/libfoo bar.so".to_string()),
                    ScriptItem::AsNeeded(vec![
                        ScriptItem::LibFlag("-l:libbar.a".to_string()),
                        ScriptItem::File("AS_NEEDED".to_string()),
                        ScriptItem::File(String::new()),
                    ]),
                ]
            )]
        );

        // Comments inside quoted strings are preserved verbatim.
        let quoted_special = br#"GROUP ( "foo/*bar" "baz#qux" "-lfoo" )"#;
        let parsed_qs = parse_gnu_linker_script(quoted_special).unwrap();
        assert_eq!(
            parsed_qs.directives[0].1,
            vec![
                ScriptItem::File("foo/*bar".to_string()),
                ScriptItem::File("baz#qux".to_string()),
                ScriptItem::File("-lfoo".to_string()),
            ]
        );
        let rewritten_qs =
            rewrite_gnu_linker_script(&parsed_qs, |p| Ok::<_, ()>(p.to_string()), |f| Ok(f.to_string()))
                .unwrap();
        assert_eq!(rewritten_qs, "GROUP ( \"foo/*bar\" \"baz#qux\" \"-lfoo\" )\n");
    }

    #[test]
    fn rejects_elf_archive_and_unsupported_directives() {
        // Binary headers -> NotALinkerScript
        assert!(!looks_like_gnu_linker_script(b"\x7fELF\x02\x01\x01\x00"));
        assert!(matches!(
            parse_gnu_linker_script(b"\x7fELF\x02\x01\x01\x00"),
            Err(LinkerScriptError::NotALinkerScript)
        ));
        assert!(!looks_like_gnu_linker_script(b"!<arch>\n/               "));
        assert!(matches!(
            parse_gnu_linker_script(b"!<arch>\n/               "),
            Err(LinkerScriptError::NotALinkerScript)
        ));
        assert!(!looks_like_gnu_linker_script(b"!<thin>\n/               "));
        assert!(matches!(
            parse_gnu_linker_script(b"!<thin>\n/               "),
            Err(LinkerScriptError::NotALinkerScript)
        ));

        // Non-UTF-8 -> NotALinkerScript
        let bad_utf8 = b"GROUP ( \xff\xfe )";
        assert!(!looks_like_gnu_linker_script(bad_utf8));
        assert!(matches!(
            parse_gnu_linker_script(bad_utf8),
            Err(LinkerScriptError::NotALinkerScript)
        ));

        // Oversized buffer -> TooLarge
        let oversized = vec![b' '; MAX_LINKER_SCRIPT_BYTES + 1];
        assert!(!looks_like_gnu_linker_script(&oversized));
        assert!(matches!(
            parse_gnu_linker_script(&oversized),
            Err(LinkerScriptError::TooLarge(n)) if n == MAX_LINKER_SCRIPT_BYTES + 1
        ));

        // Comment-only or OUTPUT_FORMAT-only -> NotALinkerScript
        assert!(!looks_like_gnu_linker_script(b"/* only a comment */\n# line"));
        assert!(matches!(
            parse_gnu_linker_script(b"/* only a comment */\n# line"),
            Err(LinkerScriptError::NotALinkerScript)
        ));
        assert!(!looks_like_gnu_linker_script(b"OUTPUT_FORMAT(elf64-x86-64)"));
        assert!(matches!(
            parse_gnu_linker_script(b"OUTPUT_FORMAT(elf64-x86-64)"),
            Err(LinkerScriptError::NotALinkerScript)
        ));

        // Unsupported top-level directives
        for unsupported in [
            "SECTIONS { .text : { *(.text) } }",
            "INCLUDE foo.ld",
            "SEARCH_DIR(/usr/lib)",
            "AS_NEEDED ( /lib/libc.so.6 )",
            "MEMORY { RAM : ORIGIN = 0, LENGTH = 1M }",
            "VERSION { V1 { global: *; }; }",
        ] {
            assert!(
                matches!(
                    parse_gnu_linker_script(unsupported.as_bytes()),
                    Err(LinkerScriptError::UnsupportedDirective(_))
                ),
                "expected UnsupportedDirective for: {unsupported}"
            );
        }

        // Malformed flags & syntax
        for malformed in [
            "GROUP ( -l )",
            "GROUP ( -l: )",
            "GROUP ( -foo )",
            "GROUP ( /* unclosed )",
            "GROUP ( \"unclosed )",
            "GROUP ( /lib/libc.so.6",
            "GROUP ( )",
            "GROUP ( , /lib/libc.so.6 )",
            "GROUP ( /lib/libc.so.6, )",
            "OUTPUT_FORMAT ( a, b )",
        ] {
            assert!(
                matches!(
                    parse_gnu_linker_script(malformed.as_bytes()),
                    Err(LinkerScriptError::Syntax(_))
                ),
                "expected Syntax error for: {malformed}"
            );
        }

        // AS_NEEDED nesting depth: 16 allowed, 17 rejected.
        let make_nested = |depth: usize| -> String {
            let mut s = "GROUP ( ".to_string();
            for _ in 0..depth {
                s.push_str("AS_NEEDED ( ");
            }
            s.push_str("libc.so.6");
            for _ in 0..depth {
                s.push_str(" )");
            }
            s.push_str(" )");
            s
        };
        assert!(parse_gnu_linker_script(make_nested(16).as_bytes()).is_ok());
        assert!(matches!(
            parse_gnu_linker_script(make_nested(17).as_bytes()),
            Err(LinkerScriptError::Syntax(_))
        ));

        // Quoted "-lfoo" parses as ScriptItem::File("-lfoo"), NOT LibFlag.
        let quoted_dash_l = parse_gnu_linker_script(br#"GROUP ( "-lfoo" )"#).unwrap();
        assert_eq!(
            quoted_dash_l.directives,
            vec![(true, vec![ScriptItem::File("-lfoo".to_string())])]
        );
    }
}

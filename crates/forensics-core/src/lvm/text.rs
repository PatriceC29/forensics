//! A small hand-written parser for LVM2's volume-group metadata text
//! format — the one non-binary format this codebase parses (see the
//! `lvm` module's own doc comment for why). Grammar, inferred directly
//! from real metadata text (not a formal spec — none is published):
//!
//! ```text
//! document := statement*
//! statement := IDENT '=' value | IDENT '{' statement* '}'
//! value := STRING | INT | '[' (scalar (',' scalar)*)? ']'
//! scalar := STRING | INT
//! ```
//! `#` starts a comment running to end of line; whitespace (including
//! newlines) between tokens is insignificant.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    List(Vec<Value>),
    Block(Vec<(String, Value)>),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    Eq,
    Comma,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            ' ' | '\t' | '\r' | '\n' => i += 1,
            '#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            '=' => {
                out.push(Token::Eq);
                i += 1;
            }
            ',' => {
                out.push(Token::Comma);
                i += 1;
            }
            '{' => {
                out.push(Token::LBrace);
                i += 1;
            }
            '}' => {
                out.push(Token::RBrace);
                i += 1;
            }
            '[' => {
                out.push(Token::LBracket);
                i += 1;
            }
            ']' => {
                out.push(Token::RBracket);
                i += 1;
            }
            '"' => {
                let start = i + 1;
                let mut j = start;
                let mut s = String::new();
                loop {
                    if j >= bytes.len() {
                        return Err("unterminated string literal".to_string());
                    }
                    match bytes[j] as char {
                        '"' => {
                            j += 1;
                            break;
                        }
                        '\\' if j + 1 < bytes.len() => {
                            s.push(bytes[j + 1] as char);
                            j += 2;
                        }
                        ch => {
                            s.push(ch);
                            j += 1;
                        }
                    }
                }
                out.push(Token::Str(s));
                i = j;
            }
            '-' | '0'..='9' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    i += 1;
                }
                let n: i64 = input[start..i]
                    .parse()
                    .map_err(|_| format!("bad integer literal {:?}", &input[start..i]))?;
                out.push(Token::Int(n));
            }
            _ if c.is_ascii_alphanumeric() || c == '_' || c == '.' => {
                let start = i;
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push(Token::Ident(input[start..i].to_string()));
            }
            other => return Err(format!("unexpected character {other:?}")),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
}

/// Real LVM metadata nests 4-5 blocks deep; recursion past this is a
/// crafted input that would otherwise overflow the stack (an abort, not a
/// catchable panic).
const MAX_BLOCK_DEPTH: usize = 64;

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let t = self.tokens.get(self.pos);
        self.pos += 1;
        t
    }

    fn parse_statements(&mut self, in_block: bool) -> Result<Vec<(String, Value)>, String> {
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => {
                    if in_block {
                        return Err("unexpected end of input inside a block".to_string());
                    }
                    break;
                }
                Some(Token::RBrace) => {
                    if !in_block {
                        return Err("unexpected '}'".to_string());
                    }
                    break;
                }
                _ => {}
            }
            let name = match self.next() {
                Some(Token::Ident(s)) => s.clone(),
                other => return Err(format!("expected an identifier, found {other:?}")),
            };
            match self.next() {
                Some(Token::Eq) => {
                    let value = self.parse_value()?;
                    out.push((name, value));
                }
                Some(Token::LBrace) => {
                    if self.depth >= MAX_BLOCK_DEPTH {
                        return Err("blocks nested too deeply".to_string());
                    }
                    self.depth += 1;
                    let body = self.parse_statements(true)?;
                    self.depth -= 1;
                    match self.next() {
                        Some(Token::RBrace) => {}
                        other => return Err(format!("expected '}}', found {other:?}")),
                    }
                    out.push((name, Value::Block(body)));
                }
                other => {
                    return Err(format!(
                        "expected '=' or '{{' after {name:?}, found {other:?}"
                    ))
                }
            }
        }
        Ok(out)
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        match self.next() {
            Some(Token::Str(s)) => Ok(Value::Str(s.clone())),
            Some(Token::Int(n)) => Ok(Value::Int(*n)),
            Some(Token::LBracket) => {
                let mut items = Vec::new();
                loop {
                    if self.peek() == Some(&Token::RBracket) {
                        self.next();
                        break;
                    }
                    items.push(match self.next() {
                        Some(Token::Str(s)) => Value::Str(s.clone()),
                        Some(Token::Int(n)) => Value::Int(*n),
                        other => {
                            return Err(format!(
                                "expected a string or integer in a list, found {other:?}"
                            ))
                        }
                    });
                    match self.peek() {
                        Some(Token::Comma) => {
                            self.next();
                        }
                        Some(Token::RBracket) => {}
                        other => {
                            return Err(format!("expected ',' or ']' in a list, found {other:?}"))
                        }
                    }
                }
                Ok(Value::List(items))
            }
            other => Err(format!("expected a value, found {other:?}")),
        }
    }
}

/// Parses a whole metadata text blob into its top-level statements — the
/// document itself has no enclosing braces, so this is exactly
/// [`Parser::parse_statements`] with `in_block: false`.
pub fn parse(input: &str) -> Result<Vec<(String, Value)>, String> {
    let tokens = tokenize(input)?;
    let mut p = Parser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
    };
    p.parse_statements(false)
}

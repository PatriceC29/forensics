//! PDF functions (ISO 32000-1 §7.10): sampled (type 0), exponential (2),
//! stitching (3) and PostScript calculator (4) -- what tint transforms and
//! shadings are made of.

use std::rc::Rc;

use super::document::Doc;
use super::filters;
use super::object::{Lexer, Obj, Token};

/// Nesting of stitched functions at most.
const MAX_DEPTH: usize = 8;
/// Calculator program size and stack at most.
const MAX_OPS: usize = 10_000;
const MAX_STACK: usize = 100;

#[derive(Debug, Clone)]
pub(super) enum Function {
    Sampled {
        domain: Vec<(f32, f32)>,
        range: Vec<(f32, f32)>,
        size: Vec<usize>,
        bps: u32,
        encode: Vec<(f32, f32)>,
        decode: Vec<(f32, f32)>,
        samples: Rc<Vec<u8>>,
    },
    Exponential {
        domain: (f32, f32),
        c0: Vec<f32>,
        c1: Vec<f32>,
        n: f32,
    },
    Stitching {
        domain: (f32, f32),
        functions: Vec<Function>,
        bounds: Vec<f32>,
        encode: Vec<(f32, f32)>,
    },
    Calculator {
        domain: Vec<(f32, f32)>,
        range: Vec<(f32, f32)>,
        program: Rc<Vec<Op>>,
    },
    /// Several functions of one input each giving one output.
    Array(Vec<Function>),
}

#[derive(Debug, Clone)]
pub(super) enum Op {
    Num(f32),
    Bool(bool),
    Word(Rc<[u8]>),
    /// `{...} if` / `{...} {...} ifelse`: the blocks' extents.
    If(usize),
    IfElse(usize, usize),
}

fn pairs(o: &Obj) -> Vec<(f32, f32)> {
    o.as_array()
        .map(|a| {
            a.chunks(2)
                .map(|p| {
                    (
                        p[0].as_f32().unwrap_or(0.0),
                        p.get(1).and_then(Obj::as_f32).unwrap_or(1.0),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn floats(o: &Obj) -> Vec<f32> {
    o.as_array()
        .map(|a| a.iter().map(|x| x.as_f32().unwrap_or(0.0)).collect())
        .unwrap_or_default()
}

impl Function {
    pub fn parse(doc: &Doc, o: &Obj) -> Option<Function> {
        Self::parse_at(doc, o, 0)
    }

    fn parse_at(doc: &Doc, o: &Obj, depth: usize) -> Option<Function> {
        if depth > MAX_DEPTH {
            return None;
        }
        let o = doc.resolve(o);
        if let Obj::Array(a) = &o {
            return Some(Function::Array(
                a.iter()
                    .filter_map(|f| Self::parse_at(doc, f, depth + 1))
                    .collect(),
            ));
        }
        let d = o.as_dict()?.clone();
        let get = |k: &[u8]| doc.get_in(&d, k);
        let domain = pairs(&get(b"Domain"));
        match get(b"FunctionType").as_int()? {
            0 => {
                let Obj::Stream(s) = &o else { return None };
                let size: Vec<usize> = floats(&get(b"Size"))
                    .iter()
                    .map(|&v| (v.max(1.0) as usize).min(1 << 16))
                    .collect();
                let range = pairs(&get(b"Range"));
                let encode = match pairs(&get(b"Encode")) {
                    e if e.len() == size.len() => e,
                    _ => size.iter().map(|&s| (0.0, (s - 1) as f32)).collect(),
                };
                let decode = match pairs(&get(b"Decode")) {
                    d if d.len() == range.len() => d,
                    _ => range.clone(),
                };
                let (samples, _) = filters::decode(doc, s).ok()?;
                Some(Function::Sampled {
                    domain,
                    range,
                    size,
                    bps: get(b"BitsPerSample").as_int().unwrap_or(8).clamp(1, 32) as u32,
                    encode,
                    decode,
                    samples: Rc::new(samples),
                })
            }
            2 => {
                let c0 = match floats(&get(b"C0")) {
                    v if v.is_empty() => vec![0.0],
                    v => v,
                };
                let c1 = match floats(&get(b"C1")) {
                    v if v.is_empty() => vec![1.0],
                    v => v,
                };
                Some(Function::Exponential {
                    domain: domain.first().copied().unwrap_or((0.0, 1.0)),
                    c0,
                    c1,
                    n: get(b"N").as_f32().unwrap_or(1.0),
                })
            }
            3 => {
                let functions = get(b"Functions")
                    .as_array()?
                    .iter()
                    .filter_map(|f| Self::parse_at(doc, f, depth + 1))
                    .collect();
                Some(Function::Stitching {
                    domain: domain.first().copied().unwrap_or((0.0, 1.0)),
                    functions,
                    bounds: floats(&get(b"Bounds")),
                    encode: pairs(&get(b"Encode")),
                })
            }
            4 => {
                let Obj::Stream(s) = &o else { return None };
                let (code, _) = filters::decode(doc, s).ok()?;
                let mut lx = Lexer::new(&code, 0);
                let mut program = Vec::new();
                // The outer braces.
                if lx.next() != Some(Token::BraceStart) {
                    return None;
                }
                parse_block(&mut lx, &mut program, 0)?;
                Some(Function::Calculator {
                    domain,
                    range: pairs(&get(b"Range")),
                    program: Rc::new(program),
                })
            }
            _ => None,
        }
    }

    /// The function's outputs at `input`.
    pub fn eval(&self, input: &[f32], out: &mut Vec<f32>) {
        out.clear();
        match self {
            Function::Array(fs) => {
                let mut one = Vec::new();
                for f in fs {
                    f.eval(input, &mut one);
                    out.push(one.first().copied().unwrap_or(0.0));
                }
            }
            Function::Exponential { domain, c0, c1, n } => {
                let x = clip(input.first().copied().unwrap_or(0.0), *domain);
                let p = if *n == 1.0 { x } else { x.powf(*n) };
                for i in 0..c0.len().max(c1.len()) {
                    let (a, b) = (
                        c0.get(i).copied().unwrap_or(0.0),
                        c1.get(i).copied().unwrap_or(1.0),
                    );
                    out.push(a + p * (b - a));
                }
            }
            Function::Stitching {
                domain,
                functions,
                bounds,
                encode,
            } => {
                let x = clip(input.first().copied().unwrap_or(0.0), *domain);
                let k = bounds
                    .iter()
                    .take_while(|&&b| x >= b)
                    .count()
                    .min(functions.len().saturating_sub(1));
                let lo = if k == 0 { domain.0 } else { bounds[k - 1] };
                let hi = bounds.get(k).copied().unwrap_or(domain.1);
                let (e0, e1) = encode.get(k).copied().unwrap_or((0.0, 1.0));
                let t = interpolate(x, lo, hi, e0, e1);
                if let Some(f) = functions.get(k) {
                    f.eval(&[t], out);
                }
            }
            Function::Sampled {
                domain,
                range,
                size,
                bps,
                encode,
                decode,
                samples,
            } => {
                let m = size.len();
                let n = range.len();
                if m == 0 || n == 0 || m > 4 {
                    return;
                }
                // Multilinear interpolation over the 2^m corners.
                let mut lo = vec![0usize; m];
                let mut frac = vec![0f32; m];
                for i in 0..m {
                    let x = clip(
                        input.get(i).copied().unwrap_or(0.0),
                        domain.get(i).copied().unwrap_or((0.0, 1.0)),
                    );
                    let (d0, d1) = domain.get(i).copied().unwrap_or((0.0, 1.0));
                    let e = interpolate(x, d0, d1, encode[i].0, encode[i].1)
                        .clamp(0.0, (size[i] - 1) as f32);
                    lo[i] = e.floor() as usize;
                    frac[i] = e - lo[i] as f32;
                }
                let max = ((1u64 << bps) - 1) as f32;
                let sample = |idx: &[usize], j: usize| -> f32 {
                    let mut pos = 0usize;
                    let mut stride = 1usize;
                    for i in 0..m {
                        pos += idx[i] * stride;
                        stride *= size[i];
                    }
                    let bit = (pos * n + j) * *bps as usize;
                    let mut v = 0u64;
                    for b in 0..*bps as usize {
                        let byte = samples.get((bit + b) / 8).copied().unwrap_or(0);
                        v = (v << 1) | u64::from((byte >> (7 - (bit + b) % 8)) & 1);
                    }
                    v as f32
                };
                for (j, &r) in range.iter().enumerate() {
                    let mut acc = 0f32;
                    for corner in 0..(1usize << m) {
                        let mut w = 1f32;
                        let mut idx = lo.clone();
                        for i in 0..m {
                            if corner >> i & 1 == 1 {
                                if idx[i] + 1 < size[i] {
                                    idx[i] += 1;
                                }
                                w *= frac[i];
                            } else {
                                w *= 1.0 - frac[i];
                            }
                        }
                        if w > 0.0 {
                            acc += w * sample(&idx, j);
                        }
                    }
                    let (dc0, dc1) = decode.get(j).copied().unwrap_or((0.0, 1.0));
                    out.push(clip(interpolate(acc, 0.0, max, dc0, dc1), r));
                }
            }
            Function::Calculator {
                domain,
                range,
                program,
            } => {
                let mut stack: Vec<Value> = input
                    .iter()
                    .enumerate()
                    .map(|(i, &x)| {
                        Value::N(clip(
                            x,
                            domain.get(i).copied().unwrap_or((f32::MIN, f32::MAX)),
                        ))
                    })
                    .collect();
                run(program, 0, program.len(), &mut stack, 0);
                let k = range.len();
                let start = stack.len().saturating_sub(k);
                for (i, v) in stack[start..].iter().enumerate() {
                    out.push(clip(v.num(), range.get(i).copied().unwrap_or((0.0, 1.0))));
                }
                while out.len() < k {
                    out.push(0.0);
                }
            }
        }
    }
}

fn clip(x: f32, (a, b): (f32, f32)) -> f32 {
    if x.is_nan() {
        a
    } else {
        x.max(a.min(b)).min(b.max(a))
    }
}

fn interpolate(x: f32, x0: f32, x1: f32, y0: f32, y1: f32) -> f32 {
    if x1 == x0 {
        y0
    } else {
        y0 + (x - x0) * (y1 - y0) / (x1 - x0)
    }
}

/// A block's operators up to its `}`; `if`/`ifelse` folded with the
/// blocks before them.
fn parse_block(lx: &mut Lexer, out: &mut Vec<Op>, depth: usize) -> Option<()> {
    if depth > MAX_DEPTH * 4 || out.len() > MAX_OPS {
        return None;
    }
    // Pending blocks (start, end) in `out`, waiting for if/ifelse.
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    loop {
        match lx.next()? {
            Token::BraceEnd => return Some(()),
            Token::BraceStart => {
                let start = out.len();
                parse_block(lx, out, depth + 1)?;
                blocks.push((start, out.len()));
            }
            Token::Obj(Obj::Int(i)) => out.push(Op::Num(i as f32)),
            Token::Obj(Obj::Real(r)) => out.push(Op::Num(r as f32)),
            Token::Obj(Obj::Bool(b)) => out.push(Op::Bool(b)),
            Token::Word(b"if") => {
                let (s, e) = blocks.pop()?;
                out.insert(s, Op::If(e - s));
            }
            Token::Word(b"ifelse") => {
                let (s2, e2) = blocks.pop()?;
                let (s1, e1) = blocks.pop()?;
                out.insert(s1, Op::IfElse(e1 - s1, e2 - s2));
            }
            Token::Word(w) => out.push(Op::Word(Rc::from(w))),
            _ => {}
        }
        if out.len() > MAX_OPS {
            return None;
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Value {
    N(f32),
    B(bool),
}

impl Value {
    fn num(self) -> f32 {
        match self {
            Value::N(n) => n,
            Value::B(b) => f32::from(u8::from(b)),
        }
    }
    fn int(self) -> i64 {
        self.num() as i64
    }
}

/// Runs `program[from..to]`; returns where execution ended.
fn run(program: &[Op], from: usize, to: usize, st: &mut Vec<Value>, depth: usize) {
    if depth > MAX_DEPTH * 4 {
        return;
    }
    let mut pc = from;
    while pc < to.min(program.len()) {
        if st.len() > MAX_STACK {
            return;
        }
        match &program[pc] {
            Op::Num(n) => st.push(Value::N(*n)),
            Op::Bool(b) => st.push(Value::B(*b)),
            Op::If(len) => {
                let c = matches!(st.pop(), Some(Value::B(true)));
                if c {
                    run(program, pc + 1, pc + 1 + len, st, depth + 1);
                }
                pc += len;
            }
            Op::IfElse(l1, l2) => {
                let c = matches!(st.pop(), Some(Value::B(true)));
                if c {
                    run(program, pc + 1, pc + 1 + l1, st, depth + 1);
                } else {
                    run(program, pc + 1 + l1, pc + 1 + l1 + l2, st, depth + 1);
                }
                pc += l1 + l2;
            }
            Op::Word(w) => word(w, st),
        }
        pc += 1;
    }
}

fn word(w: &[u8], st: &mut Vec<Value>) {
    let pop = |st: &mut Vec<Value>| st.pop().unwrap_or(Value::N(0.0));
    let n1 = |st: &mut Vec<Value>, f: fn(f32) -> f32| {
        let a = pop(st).num();
        st.push(Value::N(f(a)));
    };
    let n2 = |st: &mut Vec<Value>, f: fn(f32, f32) -> f32| {
        let b = pop(st).num();
        let a = pop(st).num();
        st.push(Value::N(f(a, b)));
    };
    let cmp = |st: &mut Vec<Value>, f: fn(f32, f32) -> bool| {
        let b = pop(st).num();
        let a = pop(st).num();
        st.push(Value::B(f(a, b)));
    };
    match w {
        b"add" => n2(st, |a, b| a + b),
        b"sub" => n2(st, |a, b| a - b),
        b"mul" => n2(st, |a, b| a * b),
        b"div" => n2(st, |a, b| if b == 0.0 { 0.0 } else { a / b }),
        b"idiv" => {
            let b = pop(st).int();
            let a = pop(st).int();
            st.push(Value::N(if b == 0 { 0.0 } else { (a / b) as f32 }));
        }
        b"mod" => {
            let b = pop(st).int();
            let a = pop(st).int();
            st.push(Value::N(if b == 0 { 0.0 } else { (a % b) as f32 }));
        }
        b"neg" => n1(st, |a| -a),
        b"abs" => n1(st, f32::abs),
        b"ceiling" => n1(st, f32::ceil),
        b"floor" => n1(st, f32::floor),
        b"round" => n1(st, |a| (a + 0.5).floor()),
        b"truncate" => n1(st, f32::trunc),
        b"sqrt" => n1(st, |a| a.max(0.0).sqrt()),
        b"sin" => n1(st, |a| a.to_radians().sin()),
        b"cos" => n1(st, |a| a.to_radians().cos()),
        b"atan" => n2(st, |a, b| {
            let d = a.atan2(b).to_degrees();
            if d < 0.0 {
                d + 360.0
            } else {
                d
            }
        }),
        b"exp" => n2(st, f32::powf),
        b"ln" => n1(st, |a| if a > 0.0 { a.ln() } else { 0.0 }),
        b"log" => n1(st, |a| if a > 0.0 { a.log10() } else { 0.0 }),
        b"cvi" => n1(st, f32::trunc),
        b"cvr" => {}
        b"eq" => cmp(st, |a, b| a == b),
        b"ne" => cmp(st, |a, b| a != b),
        b"gt" => cmp(st, |a, b| a > b),
        b"ge" => cmp(st, |a, b| a >= b),
        b"lt" => cmp(st, |a, b| a < b),
        b"le" => cmp(st, |a, b| a <= b),
        b"and" | b"or" | b"xor" => {
            let b = pop(st);
            let a = pop(st);
            st.push(match (a, b) {
                (Value::B(x), Value::B(y)) => Value::B(match w {
                    b"and" => x && y,
                    b"or" => x || y,
                    _ => x ^ y,
                }),
                (x, y) => {
                    let (x, y) = (x.int(), y.int());
                    Value::N(match w {
                        b"and" => x & y,
                        b"or" => x | y,
                        _ => x ^ y,
                    } as f32)
                }
            });
        }
        b"not" => {
            let a = pop(st);
            st.push(match a {
                Value::B(b) => Value::B(!b),
                Value::N(n) => Value::N(!(n as i64) as f32),
            });
        }
        b"bitshift" => {
            let s = pop(st).int();
            let a = pop(st).int();
            st.push(Value::N(if s >= 0 {
                a.wrapping_shl(s as u32)
            } else {
                a.wrapping_shr((-s) as u32)
            } as f32));
        }
        b"true" => st.push(Value::B(true)),
        b"false" => st.push(Value::B(false)),
        b"pop" => {
            st.pop();
        }
        b"exch" => {
            let n = st.len();
            if n >= 2 {
                st.swap(n - 1, n - 2);
            }
        }
        b"dup" => {
            if let Some(&v) = st.last() {
                st.push(v);
            }
        }
        b"copy" => {
            let k = pop(st).int().max(0) as usize;
            let n = st.len();
            if k <= n {
                st.extend_from_within(n - k..);
            }
        }
        b"index" => {
            let k = pop(st).int().max(0) as usize;
            let n = st.len();
            if k < n {
                st.push(st[n - 1 - k]);
            }
        }
        b"roll" => {
            let j = pop(st).int();
            let k = pop(st).int().max(0) as usize;
            let n = st.len();
            if k > 0 && k <= n {
                let s = &mut st[n - k..];
                let j = j.rem_euclid(k as i64) as usize;
                s.rotate_right(j);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculator() {
        let code = b"{ 2 copy gt { exch } if pop 0.5 mul }";
        let mut lx = Lexer::new(code, 0);
        assert_eq!(lx.next(), Some(Token::BraceStart));
        let mut prog = Vec::new();
        parse_block(&mut lx, &mut prog, 0).unwrap();
        let f = Function::Calculator {
            domain: vec![(0.0, 1.0), (0.0, 1.0)],
            range: vec![(0.0, 1.0)],
            program: Rc::new(prog),
        };
        let mut out = Vec::new();
        f.eval(&[0.8, 0.4], &mut out);
        assert!((out[0] - 0.2).abs() < 1e-6, "{out:?}");
    }
}

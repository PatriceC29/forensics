//! The interpreter (PLRM §3.5): operand, dictionary and execution
//! stacks, execution of names, procedures and files, control operators
//! (loops unwound through `Ctl`), and the operators that aren't about
//! graphics or fonts. Every resource is bounded: operations, nesting,
//! object sizes.

use std::collections::HashMap;
use std::rc::Rc;

use super::graphics::Graphics;
use super::object::{Key, Obj, PsArray, PsDict, PsFile, PsString};
use super::scan;

/// Operators executed at most, and time spent.
const MAX_OPS: usize = 30_000_000;
const MAX_TIME: std::time::Duration = std::time::Duration::from_secs(20);
/// Procedure/file nesting at most (each level is a Rust stack frame).
const MAX_DEPTH: usize = 400;
/// Operand stack and object sizes at most.
const MAX_STACK: usize = 100_000;
const MAX_SIZE: usize = 16 * 1024 * 1024;
/// Bytes of strings and arrays a program may allocate in all (memory is
/// never given back: a program allocating in a loop ends here).
const MAX_VM: usize = 512 * 1024 * 1024;

/// Unwinding: loop exits, `stop`, `quit`, errors, exhausted limits.
#[derive(Debug, Clone)]
pub(super) enum Ctl {
    Exit,
    Stop,
    Quit,
    Error(&'static str),
    Limit,
    /// The first page is finished (`showpage`).
    Page,
}

pub(super) type R = Result<(), Ctl>;
pub(super) type Handler = fn(&mut Interp) -> R;

pub(super) fn err<T>(e: &'static str) -> Result<T, Ctl> {
    Err(Ctl::Error(e))
}

pub(super) struct Interp {
    pub ostack: Vec<Obj>,
    pub dstack: Vec<PsDict>,
    pub systemdict: PsDict,
    pub fontdir: PsDict,
    ops_table: Vec<(&'static str, Handler)>,
    files: Vec<PsFile>,
    depth: usize,
    ops: usize,
    pub g: Graphics,
    /// `save` levels: the graphics state stack depth at each.
    pub saves: Vec<usize>,
    pub missing_fonts: bool,
    pub substituted_fonts: bool,
    pub partial: bool,
    rand: u32,
    /// Fonts: Type 1 programs and Type 42 data built once, Type 3 widths
    /// set by `setcachedevice`/`setcharwidth`, `definefont` ids.
    pub t1_cache: HashMap<usize, Rc<super::super::type1::Type1>>,
    pub tt_cache: HashMap<usize, Rc<Vec<u8>>>,
    pub t3_width: Option<(f64, f64)>,
    pub t3_mode: bool,
    pub next_fid: usize,
    started: std::time::Instant,
    /// Undefined names are skipped instead of ending the program (an
    /// Illustrator file run without its procedure sets).
    pub lenient: bool,
    vm: usize,
    /// The page to draw (from 0) and how many `showpage`s went before.
    pub target_page: usize,
    pub pages_done: usize,
}

fn num(v: f64) -> Obj {
    if v.fract() == 0.0 && v.abs() <= f64::from(i32::MAX) {
        Obj::Int(v as i64)
    } else {
        Obj::Real(v)
    }
}

impl Interp {
    pub fn new(g: Graphics) -> Interp {
        let mut table: Vec<(&'static str, Handler)> = Vec::new();
        table.extend(base_ops());
        table.extend(super::graphics::ops());
        table.extend(super::font::ops());
        let systemdict = PsDict::new();
        for (i, (name, _)) in table.iter().enumerate() {
            systemdict.put_name(name, Obj::Op(i as u16));
        }
        let userdict = PsDict::new();
        let fontdir = PsDict::new();
        let mut it = Interp {
            ostack: Vec::new(),
            dstack: vec![systemdict.clone(), userdict.clone()],
            systemdict: systemdict.clone(),
            fontdir: fontdir.clone(),
            ops_table: table,
            files: Vec::new(),
            depth: 0,
            ops: 0,
            g,
            saves: Vec::new(),
            missing_fonts: false,
            substituted_fonts: false,
            partial: false,
            rand: 1,
            t1_cache: HashMap::new(),
            tt_cache: HashMap::new(),
            t3_width: None,
            t3_mode: false,
            next_fid: 0,
            started: std::time::Instant::now(),
            lenient: false,
            vm: 0,
            target_page: 0,
            pages_done: 0,
        };
        for (name, value) in [
            ("systemdict", Obj::Dict(systemdict.clone())),
            ("userdict", Obj::Dict(userdict.clone())),
            ("globaldict", Obj::Dict(PsDict::new())),
            ("statusdict", Obj::Dict(PsDict::new())),
            ("serverdict", Obj::Dict(PsDict::new())),
            ("errordict", Obj::Dict(PsDict::new())),
            ("$error", Obj::Dict(PsDict::new())),
            ("FontDirectory", Obj::Dict(fontdir.clone())),
            ("GlobalFontDirectory", Obj::Dict(fontdir)),
            ("null", Obj::Null),
            ("true", Obj::Bool(true)),
            ("false", Obj::Bool(false)),
            ("languagelevel", Obj::Int(2)),
            ("version", Obj::Str(PsString::new(b"3010".to_vec()), false)),
            (
                "product",
                Obj::Str(PsString::new(b"Forensics".to_vec()), false),
            ),
            ("revision", Obj::Int(1)),
            ("serialnumber", Obj::Int(0)),
        ] {
            systemdict.put_name(name, value);
        }
        super::font::install(&mut it);
        it
    }

    // ----- Stacks.

    /// Accounts for `bytes` of new objects.
    pub fn alloc(&mut self, bytes: usize) -> R {
        self.vm = self.vm.saturating_add(bytes);
        if self.vm > MAX_VM {
            return err("VMerror");
        }
        Ok(())
    }

    pub fn push(&mut self, o: Obj) -> R {
        if self.ostack.len() >= MAX_STACK {
            return err("stackoverflow");
        }
        self.ostack.push(o);
        Ok(())
    }
    pub fn push_num(&mut self, v: f64) -> R {
        self.push(num(v))
    }
    pub fn pop(&mut self) -> Result<Obj, Ctl> {
        self.ostack.pop().ok_or(Ctl::Error("stackunderflow"))
    }
    pub fn pop_num(&mut self) -> Result<f64, Ctl> {
        match self.pop()? {
            o if o.num().is_some() => Ok(o.num().unwrap_or(0.0)),
            _ => err("typecheck"),
        }
    }
    pub fn pop_f32(&mut self) -> Result<f32, Ctl> {
        Ok(self.pop_num()? as f32)
    }
    pub fn pop_int(&mut self) -> Result<i64, Ctl> {
        match self.pop()? {
            Obj::Int(i) => Ok(i),
            Obj::Real(r) if r.fract() == 0.0 => Ok(r as i64),
            _ => err("typecheck"),
        }
    }
    pub fn pop_bool(&mut self) -> Result<bool, Ctl> {
        match self.pop()? {
            Obj::Bool(b) => Ok(b),
            _ => err("typecheck"),
        }
    }
    pub fn pop_proc(&mut self) -> Result<Obj, Ctl> {
        match self.pop()? {
            o @ (Obj::Array(..) | Obj::Op(_) | Obj::Name(..)) => Ok(o),
            _ => err("typecheck"),
        }
    }
    pub fn pop_dict(&mut self) -> Result<PsDict, Ctl> {
        match self.pop()? {
            Obj::Dict(d) => Ok(d),
            _ => err("typecheck"),
        }
    }
    pub fn pop_array(&mut self) -> Result<PsArray, Ctl> {
        match self.pop()? {
            Obj::Array(a, _) => Ok(a),
            _ => err("typecheck"),
        }
    }
    pub fn pop_string(&mut self) -> Result<PsString, Ctl> {
        match self.pop()? {
            Obj::Str(s, _) => Ok(s),
            _ => err("typecheck"),
        }
    }
    /// Numbers of an array (a matrix, a bounding box).
    pub fn numbers(a: &PsArray) -> Vec<f64> {
        a.items().iter().map(|o| o.num().unwrap_or(0.0)).collect()
    }

    pub fn lookup(&self, name: &Rc<str>) -> Option<Obj> {
        let k = Key::Name(name.clone());
        self.dstack.iter().rev().find_map(|d| d.get(&k))
    }

    // ----- Execution.

    fn tick(&mut self) -> R {
        self.ops += 1;
        if self.ops > MAX_OPS
            || (self.ops.is_multiple_of(4096) && self.started.elapsed() > MAX_TIME)
        {
            return Err(Ctl::Limit);
        }
        Ok(())
    }

    /// Executes `o` as `exec` does.
    pub fn exec(&mut self, o: Obj) -> R {
        self.tick()?;
        match o {
            Obj::Name(n, true) => {
                let Some(v) = self.lookup(&n) else {
                    return if self.lenient {
                        Ok(())
                    } else {
                        err("undefined")
                    };
                };
                match v {
                    Obj::Array(_, true)
                    | Obj::Op(_)
                    | Obj::Name(_, true)
                    | Obj::File(_)
                    | Obj::Str(_, true) => self.exec(v),
                    v => self.push(v),
                }
            }
            Obj::Array(a, true) => self.run_proc(&a),
            Obj::Op(i) => {
                let h = self
                    .ops_table
                    .get(usize::from(i))
                    .map(|t| t.1)
                    .ok_or(Ctl::Error("undefined"))?;
                h(self)
            }
            Obj::Str(s, true) => self.run_file(PsFile::new(Rc::new(s.bytes()), 0)),
            Obj::File(f) => self.run_file(f),
            o => self.push(o),
        }
    }

    pub fn run_proc(&mut self, a: &PsArray) -> R {
        if self.depth >= MAX_DEPTH {
            return err("execstackoverflow");
        }
        self.depth += 1;
        let r = (|| {
            for i in 0..a.len {
                let Some(o) = a.get(i) else { break };
                match o {
                    Obj::Array(_, true) => self.push(o)?,
                    o if o.is_exec() => self.exec(o)?,
                    o => self.push(o)?,
                }
            }
            Ok(())
        })();
        self.depth -= 1;
        r
    }

    pub fn run_file(&mut self, f: PsFile) -> R {
        if self.depth >= MAX_DEPTH {
            return err("execstackoverflow");
        }
        self.depth += 1;
        self.files.push(f.clone());
        let r = (|| loop {
            let ds = self.dstack.clone();
            let mut imm = |n: &str| {
                let k = Key::Name(Rc::from(n));
                ds.iter().rev().find_map(|d| d.get(&k))
            };
            let Some(t) = scan::token(&f, &mut imm) else {
                return Ok(());
            };
            match t {
                Obj::Array(_, true) => self.push(t)?,
                o if o.is_exec() => self.exec(o)?,
                o => self.push(o)?,
            }
        })();
        self.files.pop();
        self.depth -= 1;
        r
    }

    pub fn current_file(&self) -> Option<PsFile> {
        self.files.last().cloned()
    }

    /// Calls procedure `p` (any executable) and returns.
    pub fn call(&mut self, p: Obj) -> R {
        match p {
            Obj::Array(a, _) => self.run_proc(&a),
            o => self.exec(o),
        }
    }
}

fn count_to_mark(it: &Interp) -> Result<usize, Ctl> {
    it.ostack
        .iter()
        .rev()
        .position(|o| matches!(o, Obj::Mark))
        .ok_or(Ctl::Error("unmatchedmark"))
}

fn arith(it: &mut Interp, f: fn(f64, f64) -> f64, int: Option<fn(i64, i64) -> Option<i64>>) -> R {
    let b = it.pop()?;
    let a = it.pop()?;
    match (&a, &b, int) {
        (Obj::Int(x), Obj::Int(y), Some(g)) => match g(*x, *y) {
            Some(v) if v.abs() <= i64::from(i32::MAX) => it.push(Obj::Int(v)),
            _ => it.push(Obj::Real(f(*x as f64, *y as f64))),
        },
        _ => {
            let (Some(x), Some(y)) = (a.num(), b.num()) else {
                return err("typecheck");
            };
            it.push(Obj::Real(f(x, y)))
        }
    }
}

fn unary(it: &mut Interp, f: fn(f64) -> f64, keep_int: bool) -> R {
    match it.pop()? {
        Obj::Int(i) if keep_int => it.push_num(f(i as f64)),
        o => {
            let v = o.num().ok_or(Ctl::Error("typecheck"))?;
            it.push(Obj::Real(f(v)))
        }
    }
}

fn compare(it: &mut Interp, f: fn(std::cmp::Ordering) -> bool) -> R {
    let b = it.pop()?;
    let a = it.pop()?;
    let ord = match (&a, &b) {
        (x, y) if x.num().is_some() && y.num().is_some() => x
            .num()
            .partial_cmp(&y.num())
            .unwrap_or(std::cmp::Ordering::Equal),
        (Obj::Str(x, _), Obj::Str(y, _)) => x.bytes().cmp(&y.bytes()),
        _ => return err("typecheck"),
    };
    it.push(Obj::Bool(f(ord)))
}

fn logic(it: &mut Interp, fb: fn(bool, bool) -> bool, fi: fn(i64, i64) -> i64) -> R {
    let b = it.pop()?;
    let a = it.pop()?;
    match (a, b) {
        (Obj::Bool(x), Obj::Bool(y)) => it.push(Obj::Bool(fb(x, y))),
        (Obj::Int(x), Obj::Int(y)) => it.push(Obj::Int(fi(x, y))),
        _ => err("typecheck"),
    }
}

/// Text of an object as `cvs`/`=` give it.
pub(super) fn text(o: &Obj) -> Vec<u8> {
    match o {
        Obj::Int(i) => i.to_string().into_bytes(),
        Obj::Real(r) => {
            let s = format!("{r}");
            if s.contains('.') || s.contains('e') {
                s.into_bytes()
            } else {
                format!("{s}.0").into_bytes()
            }
        }
        Obj::Bool(b) => b.to_string().into_bytes(),
        Obj::Name(n, _) => n.as_bytes().to_vec(),
        Obj::Str(s, _) => s.bytes(),
        Obj::Op(_) => b"--operator--".to_vec(),
        _ => b"--nostringval--".to_vec(),
    }
}

/// Replaces executable names bound to operators by the operators
/// (`bind`), recursively.
fn bind(it: &Interp, a: &PsArray, depth: usize) {
    if depth > 64 {
        return;
    }
    for i in 0..a.len {
        let Some(o) = a.get(i) else { break };
        match o {
            Obj::Name(n, true) => {
                if let Some(op @ Obj::Op(_)) = it.lookup(&n) {
                    a.buf.borrow_mut()[a.start + i] = op;
                }
            }
            Obj::Array(sub, true) => bind(it, &sub, depth + 1),
            _ => {}
        }
    }
}

fn base_ops() -> Vec<(&'static str, Handler)> {
    vec![
        // Stack.
        ("pop", |it| it.pop().map(|_| ())),
        ("exch", |it| {
            let b = it.pop()?;
            let a = it.pop()?;
            it.push(b)?;
            it.push(a)
        }),
        ("dup", |it| {
            let a = it
                .ostack
                .last()
                .cloned()
                .ok_or(Ctl::Error("stackunderflow"))?;
            it.push(a)
        }),
        ("copy", |it| match it.pop()? {
            Obj::Int(n) => {
                let n = usize::try_from(n).map_err(|_| Ctl::Error("rangecheck"))?;
                let len = it.ostack.len();
                if n > len {
                    return err("stackunderflow");
                }
                if len + n > MAX_STACK {
                    return err("stackoverflow");
                }
                it.alloc(n * std::mem::size_of::<Obj>())?;
                it.ostack.extend_from_within(len - n..);
                Ok(())
            }
            Obj::Str(dst, _) => {
                let src = it.pop_string()?;
                let bytes = src.bytes();
                if bytes.len() > dst.len {
                    return err("rangecheck");
                }
                {
                    let mut b = dst.buf.borrow_mut();
                    b[dst.start..dst.start + bytes.len()].copy_from_slice(&bytes);
                }
                it.push(Obj::Str(
                    PsString {
                        buf: dst.buf,
                        start: dst.start,
                        len: bytes.len(),
                    },
                    false,
                ))
            }
            Obj::Array(dst, x) => {
                let src = it.pop_array()?;
                let items = src.items();
                if items.len() > dst.len {
                    return err("rangecheck");
                }
                {
                    let mut b = dst.buf.borrow_mut();
                    for (i, o) in items.iter().enumerate() {
                        b[dst.start + i] = o.clone();
                    }
                }
                it.push(Obj::Array(
                    PsArray {
                        buf: dst.buf,
                        start: dst.start,
                        len: items.len(),
                    },
                    x,
                ))
            }
            Obj::Dict(dst) => {
                let src = it.pop_dict()?;
                let entries: Vec<(Key, Obj)> = src
                    .0
                    .borrow()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (k, v) in entries {
                    dst.put(k, v);
                }
                it.push(Obj::Dict(dst))
            }
            _ => err("typecheck"),
        }),
        ("index", |it| {
            let n = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            let len = it.ostack.len();
            let o = it
                .ostack
                .get(len.checked_sub(n + 1).ok_or(Ctl::Error("stackunderflow"))?)
                .cloned()
                .ok_or(Ctl::Error("stackunderflow"))?;
            it.push(o)
        }),
        ("roll", |it| {
            let j = it.pop_int()?;
            let n = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            let len = it.ostack.len();
            if n > len {
                return err("stackunderflow");
            }
            if n > 0 {
                let s = &mut it.ostack[len - n..];
                s.rotate_right(j.rem_euclid(n as i64) as usize);
            }
            Ok(())
        }),
        ("clear", |it| {
            it.ostack.clear();
            Ok(())
        }),
        ("count", |it| it.push(Obj::Int(it.ostack.len() as i64))),
        ("mark", |it| it.push(Obj::Mark)),
        ("[", |it| it.push(Obj::Mark)),
        ("<<", |it| it.push(Obj::Mark)),
        ("cleartomark", |it| {
            let n = count_to_mark(it)?;
            let len = it.ostack.len();
            it.ostack.truncate(len - n - 1);
            Ok(())
        }),
        ("counttomark", |it| {
            let n = count_to_mark(it)?;
            it.push(Obj::Int(n as i64))
        }),
        ("]", |it| {
            let n = count_to_mark(it)?;
            let len = it.ostack.len();
            let items = it.ostack.split_off(len - n);
            it.ostack.pop();
            it.alloc(n * std::mem::size_of::<Obj>())?;
            it.push(Obj::Array(PsArray::new(items), false))
        }),
        (">>", |it| {
            let n = count_to_mark(it)?;
            let len = it.ostack.len();
            let items = it.ostack.split_off(len - n);
            it.ostack.pop();
            it.alloc(n * std::mem::size_of::<Obj>())?;
            let d = PsDict::new();
            for pair in items.chunks(2) {
                if let [k, v] = pair {
                    d.put(k.key(), v.clone());
                }
            }
            it.push(Obj::Dict(d))
        }),
        // Arithmetic.
        ("add", |it| arith(it, |a, b| a + b, Some(i64::checked_add))),
        ("sub", |it| arith(it, |a, b| a - b, Some(i64::checked_sub))),
        ("mul", |it| arith(it, |a, b| a * b, Some(i64::checked_mul))),
        ("div", |it| {
            let b = it.pop_num()?;
            let a = it.pop_num()?;
            if b == 0.0 {
                return err("undefinedresult");
            }
            it.push(Obj::Real(a / b))
        }),
        ("idiv", |it| {
            let b = it.pop_int()?;
            let a = it.pop_int()?;
            it.push(Obj::Int(
                a.checked_div(b).ok_or(Ctl::Error("undefinedresult"))?,
            ))
        }),
        ("mod", |it| {
            let b = it.pop_int()?;
            let a = it.pop_int()?;
            it.push(Obj::Int(
                a.checked_rem(b).ok_or(Ctl::Error("undefinedresult"))?,
            ))
        }),
        ("neg", |it| unary(it, |a| -a, true)),
        ("abs", |it| unary(it, f64::abs, true)),
        ("ceiling", |it| unary(it, f64::ceil, true)),
        ("floor", |it| unary(it, f64::floor, true)),
        ("round", |it| unary(it, |a| (a + 0.5).floor(), true)),
        ("truncate", |it| unary(it, f64::trunc, true)),
        ("sqrt", |it| unary(it, |a| a.max(0.0).sqrt(), false)),
        ("sin", |it| unary(it, |a| a.to_radians().sin(), false)),
        ("cos", |it| unary(it, |a| a.to_radians().cos(), false)),
        ("atan", |it| {
            let b = it.pop_num()?;
            let a = it.pop_num()?;
            let d = a.atan2(b).to_degrees();
            it.push(Obj::Real(if d < 0.0 { d + 360.0 } else { d }))
        }),
        ("exp", |it| {
            let b = it.pop_num()?;
            let a = it.pop_num()?;
            it.push(Obj::Real(a.powf(b)))
        }),
        ("ln", |it| {
            unary(it, |a| if a > 0.0 { a.ln() } else { 0.0 }, false)
        }),
        ("log", |it| {
            unary(it, |a| if a > 0.0 { a.log10() } else { 0.0 }, false)
        }),
        ("rand", |it| {
            it.rand = it.rand.wrapping_mul(1_103_515_245).wrapping_add(12345);
            it.push(Obj::Int(i64::from((it.rand >> 1) & 0x7FFF_FFFF)))
        }),
        ("srand", |it| {
            it.rand = it.pop_int()? as u32;
            Ok(())
        }),
        ("rrand", |it| it.push(Obj::Int(i64::from(it.rand)))),
        ("cvi", |it| match it.pop()? {
            Obj::Str(s, _) => {
                let v: f64 = String::from_utf8_lossy(&s.bytes())
                    .trim()
                    .parse()
                    .map_err(|_| Ctl::Error("syntaxerror"))?;
                it.push(Obj::Int(v.trunc() as i64))
            }
            o => it.push(Obj::Int(
                o.num().ok_or(Ctl::Error("typecheck"))?.trunc() as i64
            )),
        }),
        ("cvr", |it| match it.pop()? {
            Obj::Str(s, _) => {
                let v: f64 = String::from_utf8_lossy(&s.bytes())
                    .trim()
                    .parse()
                    .map_err(|_| Ctl::Error("syntaxerror"))?;
                it.push(Obj::Real(v))
            }
            o => it.push(Obj::Real(o.num().ok_or(Ctl::Error("typecheck"))?)),
        }),
        // Relational, boolean, bitwise.
        ("eq", |it| {
            let b = it.pop()?;
            let a = it.pop()?;
            it.push(Obj::Bool(a.ps_eq(&b)))
        }),
        ("ne", |it| {
            let b = it.pop()?;
            let a = it.pop()?;
            it.push(Obj::Bool(!a.ps_eq(&b)))
        }),
        ("gt", |it| compare(it, std::cmp::Ordering::is_gt)),
        ("ge", |it| compare(it, std::cmp::Ordering::is_ge)),
        ("lt", |it| compare(it, std::cmp::Ordering::is_lt)),
        ("le", |it| compare(it, std::cmp::Ordering::is_le)),
        ("and", |it| logic(it, |a, b| a && b, |a, b| a & b)),
        ("or", |it| logic(it, |a, b| a || b, |a, b| a | b)),
        ("xor", |it| logic(it, |a, b| a ^ b, |a, b| a ^ b)),
        ("not", |it| match it.pop()? {
            Obj::Bool(b) => it.push(Obj::Bool(!b)),
            Obj::Int(i) => it.push(Obj::Int(!i)),
            _ => err("typecheck"),
        }),
        ("bitshift", |it| {
            let s = it.pop_int()?;
            let a = it.pop_int()? as i32;
            it.push(Obj::Int(i64::from(if s >= 0 {
                a.wrapping_shl(s as u32)
            } else {
                ((a as u32) >> (-s).min(31)) as i32
            })))
        }),
        // Types and conversion.
        ("type", |it| {
            let o = it.pop()?;
            it.push(Obj::Name(Rc::from(o.type_name()), true))
        }),
        ("cvlit", |it| {
            let o = it.pop()?;
            it.push(o.with_exec(false))
        }),
        ("cvx", |it| {
            let o = it.pop()?;
            it.push(o.with_exec(true))
        }),
        ("xcheck", |it| {
            let o = it.pop()?;
            it.push(Obj::Bool(o.is_exec()))
        }),
        ("executeonly", |_| Ok(())),
        ("noaccess", |_| Ok(())),
        ("readonly", |_| Ok(())),
        ("rcheck", |it| {
            it.pop()?;
            it.push(Obj::Bool(true))
        }),
        ("wcheck", |it| {
            it.pop()?;
            it.push(Obj::Bool(true))
        }),
        ("cvn", |it| match it.pop()? {
            Obj::Str(s, x) => it.push(Obj::Name(
                Rc::from(String::from_utf8_lossy(&s.bytes()).as_ref()),
                x,
            )),
            o @ Obj::Name(..) => it.push(o),
            _ => err("typecheck"),
        }),
        ("cvs", |it| {
            let dst = it.pop_string()?;
            let o = it.pop()?;
            let t = text(&o);
            if t.len() > dst.len {
                return err("rangecheck");
            }
            dst.buf.borrow_mut()[dst.start..dst.start + t.len()].copy_from_slice(&t);
            it.push(Obj::Str(
                PsString {
                    buf: dst.buf,
                    start: dst.start,
                    len: t.len(),
                },
                false,
            ))
        }),
        ("cvrs", |it| {
            let dst = it.pop_string()?;
            let radix = it.pop_int()?.clamp(2, 36) as u32;
            let v = it.pop_num()?;
            let mut n = (v as i64 as u32) as u64;
            let mut digits = Vec::new();
            loop {
                let d = (n % u64::from(radix)) as u32;
                digits.push(
                    std::char::from_digit(d, radix)
                        .unwrap_or('0')
                        .to_ascii_uppercase() as u8,
                );
                n /= u64::from(radix);
                if n == 0 {
                    break;
                }
            }
            digits.reverse();
            if digits.len() > dst.len {
                return err("rangecheck");
            }
            dst.buf.borrow_mut()[dst.start..dst.start + digits.len()].copy_from_slice(&digits);
            it.push(Obj::Str(
                PsString {
                    buf: dst.buf,
                    start: dst.start,
                    len: digits.len(),
                },
                false,
            ))
        }),
        // Arrays, strings, dictionaries.
        ("array", |it| {
            let n = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            if n > MAX_SIZE {
                return err("limitcheck");
            }
            it.alloc(n * std::mem::size_of::<Obj>())?;
            it.push(Obj::Array(PsArray::new(vec![Obj::Null; n]), false))
        }),
        ("string", |it| {
            let n = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            if n > MAX_SIZE {
                return err("limitcheck");
            }
            it.alloc(n)?;
            it.push(Obj::Str(PsString::new(vec![0; n]), false))
        }),
        ("dict", |it| {
            it.pop_int()?;
            it.push(Obj::Dict(PsDict::new()))
        }),
        ("length", |it| match it.pop()? {
            Obj::Str(s, _) => it.push(Obj::Int(s.len as i64)),
            Obj::Array(a, _) => it.push(Obj::Int(a.len as i64)),
            Obj::Dict(d) => it.push(Obj::Int(d.0.borrow().len() as i64)),
            Obj::Name(n, _) => it.push(Obj::Int(n.len() as i64)),
            _ => err("typecheck"),
        }),
        ("maxlength", |it| {
            let d = it.pop_dict()?;
            let n = d.0.borrow().len() as i64 + 100;
            it.push(Obj::Int(n))
        }),
        ("get", |it| {
            let k = it.pop()?;
            match it.pop()? {
                Obj::Dict(d) => {
                    let v = d.get(&k.key()).ok_or(Ctl::Error("undefined"))?;
                    it.push(v)
                }
                Obj::Array(a, _) => {
                    let i = usize::try_from(k.num().ok_or(Ctl::Error("typecheck"))? as i64)
                        .map_err(|_| Ctl::Error("rangecheck"))?;
                    let v = a.get(i).ok_or(Ctl::Error("rangecheck"))?;
                    it.push(v)
                }
                Obj::Str(s, _) => {
                    let i = usize::try_from(k.num().ok_or(Ctl::Error("typecheck"))? as i64)
                        .map_err(|_| Ctl::Error("rangecheck"))?;
                    if i >= s.len {
                        return err("rangecheck");
                    }
                    let v = s.buf.borrow()[s.start + i];
                    it.push(Obj::Int(i64::from(v)))
                }
                _ => err("typecheck"),
            }
        }),
        ("put", |it| {
            let v = it.pop()?;
            let k = it.pop()?;
            match it.pop()? {
                Obj::Dict(d) => {
                    d.put(k.key(), v);
                    Ok(())
                }
                Obj::Array(a, _) => {
                    let i = usize::try_from(k.num().ok_or(Ctl::Error("typecheck"))? as i64)
                        .map_err(|_| Ctl::Error("rangecheck"))?;
                    if i >= a.len {
                        return err("rangecheck");
                    }
                    a.buf.borrow_mut()[a.start + i] = v;
                    Ok(())
                }
                Obj::Str(s, _) => {
                    let i = usize::try_from(k.num().ok_or(Ctl::Error("typecheck"))? as i64)
                        .map_err(|_| Ctl::Error("rangecheck"))?;
                    if i >= s.len {
                        return err("rangecheck");
                    }
                    s.buf.borrow_mut()[s.start + i] = v.num().unwrap_or(0.0) as i64 as u8;
                    Ok(())
                }
                _ => err("typecheck"),
            }
        }),
        ("getinterval", |it| {
            let n = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            let i = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            match it.pop()? {
                Obj::Str(s, x) => {
                    if i + n > s.len {
                        return err("rangecheck");
                    }
                    it.push(Obj::Str(
                        PsString {
                            buf: s.buf,
                            start: s.start + i,
                            len: n,
                        },
                        x,
                    ))
                }
                Obj::Array(a, x) => {
                    if i + n > a.len {
                        return err("rangecheck");
                    }
                    it.push(Obj::Array(
                        PsArray {
                            buf: a.buf,
                            start: a.start + i,
                            len: n,
                        },
                        x,
                    ))
                }
                _ => err("typecheck"),
            }
        }),
        ("putinterval", |it| {
            let src = it.pop()?;
            let i = usize::try_from(it.pop_int()?).map_err(|_| Ctl::Error("rangecheck"))?;
            match (it.pop()?, src) {
                (Obj::Str(d, _), Obj::Str(s, _)) => {
                    let b = s.bytes();
                    if i + b.len() > d.len {
                        return err("rangecheck");
                    }
                    d.buf.borrow_mut()[d.start + i..d.start + i + b.len()].copy_from_slice(&b);
                    Ok(())
                }
                (Obj::Array(d, _), Obj::Array(s, _)) => {
                    let items = s.items();
                    if i + items.len() > d.len {
                        return err("rangecheck");
                    }
                    let mut buf = d.buf.borrow_mut();
                    for (k, o) in items.into_iter().enumerate() {
                        buf[d.start + i + k] = o;
                    }
                    Ok(())
                }
                _ => err("typecheck"),
            }
        }),
        ("aload", |it| {
            let a = it.pop_array()?;
            for o in a.items() {
                it.push(o)?;
            }
            it.push(Obj::Array(a, false))
        }),
        ("astore", |it| {
            let a = it.pop_array()?;
            let len = it.ostack.len();
            if a.len > len {
                return err("stackunderflow");
            }
            let items = it.ostack.split_off(len - a.len);
            {
                let mut b = a.buf.borrow_mut();
                for (i, o) in items.into_iter().enumerate() {
                    b[a.start + i] = o;
                }
            }
            it.push(Obj::Array(a, false))
        }),
        ("begin", |it| {
            let d = it.pop_dict()?;
            if it.dstack.len() > 1000 {
                return err("dictstackoverflow");
            }
            it.dstack.push(d);
            Ok(())
        }),
        ("end", |it| {
            if it.dstack.len() > 2 {
                it.dstack.pop();
            }
            Ok(())
        }),
        ("def", |it| {
            let v = it.pop()?;
            let k = it.pop()?;
            it.dstack
                .last()
                .ok_or(Ctl::Error("dictstackunderflow"))?
                .put(k.key(), v);
            Ok(())
        }),
        ("load", |it| {
            let k = it.pop()?.key();
            let v = it
                .dstack
                .iter()
                .rev()
                .find_map(|d| d.get(&k))
                .ok_or(Ctl::Error("undefined"))?;
            it.push(v)
        }),
        ("store", |it| {
            let v = it.pop()?;
            let k = it.pop()?.key();
            let d = it
                .dstack
                .iter()
                .rev()
                .find(|d| d.get(&k).is_some())
                .cloned()
                .unwrap_or_else(|| it.dstack.last().cloned().unwrap_or_else(PsDict::new));
            d.put(k, v);
            Ok(())
        }),
        ("known", |it| {
            let k = it.pop()?.key();
            let d = it.pop_dict()?;
            it.push(Obj::Bool(d.get(&k).is_some()))
        }),
        ("where", |it| {
            let k = it.pop()?.key();
            match it
                .dstack
                .iter()
                .rev()
                .find(|d| d.get(&k).is_some())
                .cloned()
            {
                Some(d) => {
                    it.push(Obj::Dict(d))?;
                    it.push(Obj::Bool(true))
                }
                None => it.push(Obj::Bool(false)),
            }
        }),
        ("undef", |it| {
            let k = it.pop()?.key();
            let d = it.pop_dict()?;
            d.0.borrow_mut().remove(&k);
            Ok(())
        }),
        ("currentdict", |it| {
            let d = it
                .dstack
                .last()
                .cloned()
                .ok_or(Ctl::Error("dictstackunderflow"))?;
            it.push(Obj::Dict(d))
        }),
        ("countdictstack", |it| {
            it.push(Obj::Int(it.dstack.len() as i64))
        }),
        ("cleardictstack", |it| {
            it.dstack.truncate(2);
            Ok(())
        }),
        ("forall", |it| {
            let p = it.pop_proc()?;
            match it.pop()? {
                Obj::Array(a, _) => {
                    for o in a.items() {
                        it.push(o)?;
                        match it.call(p.clone()) {
                            Err(Ctl::Exit) => break,
                            r => r?,
                        }
                    }
                    Ok(())
                }
                Obj::Str(s, _) => {
                    for b in s.bytes() {
                        it.push(Obj::Int(i64::from(b)))?;
                        match it.call(p.clone()) {
                            Err(Ctl::Exit) => break,
                            r => r?,
                        }
                    }
                    Ok(())
                }
                Obj::Dict(d) => {
                    let entries: Vec<(Key, Obj)> =
                        d.0.borrow()
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                    for (k, v) in entries {
                        let key = match k {
                            Key::Name(n) => Obj::Name(n, false),
                            Key::Int(i) => Obj::Int(i),
                            Key::Bool(b) => Obj::Bool(b),
                            Key::Other(_) => Obj::Null,
                        };
                        it.push(key)?;
                        it.push(v)?;
                        match it.call(p.clone()) {
                            Err(Ctl::Exit) => break,
                            r => r?,
                        }
                    }
                    Ok(())
                }
                _ => err("typecheck"),
            }
        }),
        ("search", |it| {
            let seek = it.pop_string()?.bytes();
            let s = it.pop_string()?;
            let b = s.bytes();
            match (!seek.is_empty())
                .then(|| b.windows(seek.len()).position(|w| w == seek.as_slice()))
                .flatten()
            {
                Some(p) => {
                    let part = |start: usize, len: usize| {
                        Obj::Str(
                            PsString {
                                buf: s.buf.clone(),
                                start: s.start + start,
                                len,
                            },
                            false,
                        )
                    };
                    it.push(part(p + seek.len(), b.len() - p - seek.len()))?;
                    it.push(part(p, seek.len()))?;
                    it.push(part(0, p))?;
                    it.push(Obj::Bool(true))
                }
                None => {
                    it.push(Obj::Str(s, false))?;
                    it.push(Obj::Bool(false))
                }
            }
        }),
        ("anchorsearch", |it| {
            let seek = it.pop_string()?.bytes();
            let s = it.pop_string()?;
            if s.bytes().starts_with(&seek) {
                it.push(Obj::Str(
                    PsString {
                        buf: s.buf.clone(),
                        start: s.start + seek.len(),
                        len: s.len - seek.len(),
                    },
                    false,
                ))?;
                it.push(Obj::Str(
                    PsString {
                        buf: s.buf,
                        start: s.start,
                        len: seek.len(),
                    },
                    false,
                ))?;
                it.push(Obj::Bool(true))
            } else {
                it.push(Obj::Str(s, false))?;
                it.push(Obj::Bool(false))
            }
        }),
        ("token", |it| match it.pop()? {
            Obj::Str(s, _) => {
                let f = PsFile::new(Rc::new(s.bytes()), 0);
                let t = scan::token(&f, &mut |_| None);
                match t {
                    Some(t) => {
                        let used = f.0.borrow().pos.min(s.len);
                        it.push(Obj::Str(
                            PsString {
                                buf: s.buf,
                                start: s.start + used,
                                len: s.len - used,
                            },
                            false,
                        ))?;
                        it.push(t)?;
                        it.push(Obj::Bool(true))
                    }
                    None => it.push(Obj::Bool(false)),
                }
            }
            Obj::File(f) => match scan::token(&f, &mut |_| None) {
                Some(t) => {
                    it.push(t)?;
                    it.push(Obj::Bool(true))
                }
                None => it.push(Obj::Bool(false)),
            },
            _ => err("typecheck"),
        }),
        // Control.
        ("exec", |it| {
            let o = it.pop()?;
            it.exec(o)
        }),
        ("if", |it| {
            let p = it.pop_proc()?;
            if it.pop_bool()? {
                it.call(p)?;
            }
            Ok(())
        }),
        ("ifelse", |it| {
            let p2 = it.pop_proc()?;
            let p1 = it.pop_proc()?;
            if it.pop_bool()? {
                it.call(p1)
            } else {
                it.call(p2)
            }
        }),
        ("for", |it| {
            let p = it.pop_proc()?;
            let limit = it.pop()?;
            let inc = it.pop()?;
            let init = it.pop()?;
            let ints = matches!((&init, &inc), (Obj::Int(_), Obj::Int(_)));
            let (mut v, step, lim) = (
                init.num().ok_or(Ctl::Error("typecheck"))?,
                inc.num().ok_or(Ctl::Error("typecheck"))?,
                limit.num().ok_or(Ctl::Error("typecheck"))?,
            );
            loop {
                if (step >= 0.0 && v > lim) || (step < 0.0 && v < lim) {
                    break;
                }
                it.push(if ints {
                    Obj::Int(v as i64)
                } else {
                    Obj::Real(v)
                })?;
                match it.call(p.clone()) {
                    Err(Ctl::Exit) => break,
                    r => r?,
                }
                v += step;
                if step == 0.0 {
                    it.tick()?;
                }
            }
            Ok(())
        }),
        ("repeat", |it| {
            let p = it.pop_proc()?;
            let n = it.pop_int()?;
            for _ in 0..n.max(0) {
                match it.call(p.clone()) {
                    Err(Ctl::Exit) => break,
                    r => r?,
                }
            }
            Ok(())
        }),
        ("loop", |it| {
            let p = it.pop_proc()?;
            loop {
                it.tick()?;
                match it.call(p.clone()) {
                    Err(Ctl::Exit) => break,
                    r => r?,
                }
            }
            Ok(())
        }),
        ("exit", |_| Err(Ctl::Exit)),
        ("stop", |_| Err(Ctl::Stop)),
        ("stopped", |it| {
            let o = it.pop()?;
            let depth = it.ostack.len();
            match it.call(o) {
                Ok(()) => it.push(Obj::Bool(false)),
                Err(Ctl::Stop | Ctl::Error(_) | Ctl::Exit) => {
                    it.ostack
                        .truncate(it.ostack.len().max(depth.saturating_sub(64)));
                    it.push(Obj::Bool(true))
                }
                Err(e) => Err(e),
            }
        }),
        ("quit", |_| Err(Ctl::Quit)),
        ("bind", |it| {
            if let Some(Obj::Array(a, _)) = it.ostack.last().cloned() {
                bind(it, &a, 0);
            }
            Ok(())
        }),
        ("countexecstack", |it| it.push(Obj::Int(it.depth as i64))),
        ("execstack", |it| {
            let a = it.pop_array()?;
            it.push(Obj::Array(
                PsArray {
                    buf: a.buf,
                    start: a.start,
                    len: 0,
                },
                false,
            ))
        }),
        // Virtual memory: `restore` only undoes graphics states.
        ("save", |it| {
            let level = it.saves.len();
            it.saves.push(it.g.stack_depth());
            it.g.gsave();
            it.push(Obj::Save(level))
        }),
        ("restore", |it| {
            let Obj::Save(level) = it.pop()? else {
                return err("typecheck");
            };
            if let Some(&depth) = it.saves.get(level) {
                it.g.restore_to(depth);
                it.saves.truncate(level);
            }
            Ok(())
        }),
        ("vmstatus", |it| {
            it.push(Obj::Int(it.saves.len() as i64))?;
            it.push(Obj::Int(100_000))?;
            it.push(Obj::Int(10_000_000))
        }),
        ("setglobal", |it| it.pop().map(|_| ())),
        ("currentglobal", |it| it.push(Obj::Bool(false))),
        ("gcheck", |it| {
            it.pop()?;
            it.push(Obj::Bool(false))
        }),
        ("realtime", |it| it.push(Obj::Int(0))),
        ("usertime", |it| it.push(Obj::Int(0))),
        // Output goes nowhere.
        ("print", |it| it.pop().map(|_| ())),
        ("=", |it| it.pop().map(|_| ())),
        ("==", |it| it.pop().map(|_| ())),
        ("stack", |_| Ok(())),
        ("pstack", |_| Ok(())),
        ("flush", |_| Ok(())),
        ("flushfile", |it| it.pop().map(|_| ())),
        ("handleerror", |_| Ok(())),
        // Files.
        ("currentfile", |it| match it.current_file() {
            Some(f) => it.push(Obj::File(f)),
            None => it.push(Obj::File(PsFile::new(Rc::new(Vec::new()), 0))),
        }),
        ("closefile", |it| {
            if let Obj::File(f) = it.pop()? {
                let len = f.0.borrow().data.len();
                f.0.borrow_mut().pos = len;
            }
            Ok(())
        }),
        ("read", |it| {
            let Obj::File(f) = it.pop()? else {
                return err("typecheck");
            };
            let b = {
                let mut st = f.0.borrow_mut();
                let b = st.data.get(st.pos).copied();
                st.pos += usize::from(b.is_some());
                b
            };
            match b {
                Some(b) => {
                    it.push(Obj::Int(i64::from(b)))?;
                    it.push(Obj::Bool(true))
                }
                None => it.push(Obj::Bool(false)),
            }
        }),
        ("readhexstring", |it| {
            let s = it.pop_string()?;
            let Obj::File(f) = it.pop()? else {
                return err("typecheck");
            };
            let mut out = Vec::with_capacity(s.len);
            {
                let mut st = f.0.borrow_mut();
                let mut hi = None;
                while out.len() < s.len {
                    let Some(&b) = st.data.get(st.pos) else { break };
                    st.pos += 1;
                    let Some(v) = (b as char).to_digit(16) else {
                        continue;
                    };
                    match hi.take() {
                        Some(h) => out.push((h << 4 | v) as u8),
                        None => hi = Some(v),
                    }
                }
            }
            let full = out.len() == s.len;
            s.buf.borrow_mut()[s.start..s.start + out.len()].copy_from_slice(&out);
            it.push(Obj::Str(
                PsString {
                    buf: s.buf,
                    start: s.start,
                    len: out.len(),
                },
                false,
            ))?;
            it.push(Obj::Bool(full))
        }),
        ("readstring", |it| {
            let s = it.pop_string()?;
            let Obj::File(f) = it.pop()? else {
                return err("typecheck");
            };
            let out = {
                let mut st = f.0.borrow_mut();
                let end = (st.pos + s.len).min(st.data.len());
                let out = st.data[st.pos.min(end)..end].to_vec();
                st.pos = end;
                out
            };
            let full = out.len() == s.len;
            s.buf.borrow_mut()[s.start..s.start + out.len()].copy_from_slice(&out);
            it.push(Obj::Str(
                PsString {
                    buf: s.buf,
                    start: s.start,
                    len: out.len(),
                },
                false,
            ))?;
            it.push(Obj::Bool(full))
        }),
        ("readline", |it| {
            let s = it.pop_string()?;
            let Obj::File(f) = it.pop()? else {
                return err("typecheck");
            };
            let (out, found) = {
                let mut st = f.0.borrow_mut();
                let mut out = Vec::new();
                let mut found = false;
                while let Some(&b) = st.data.get(st.pos) {
                    st.pos += 1;
                    if b == b'\n' || b == b'\r' {
                        if b == b'\r' && st.data.get(st.pos) == Some(&b'\n') {
                            st.pos += 1;
                        }
                        found = true;
                        break;
                    }
                    if out.len() < s.len {
                        out.push(b);
                    }
                }
                (out, found)
            };
            s.buf.borrow_mut()[s.start..s.start + out.len()].copy_from_slice(&out);
            it.push(Obj::Str(
                PsString {
                    buf: s.buf,
                    start: s.start,
                    len: out.len(),
                },
                false,
            ))?;
            it.push(Obj::Bool(found))
        }),
        ("bytesavailable", |it| {
            let Obj::File(f) = it.pop()? else {
                return err("typecheck");
            };
            let st = f.0.borrow();
            it.push(Obj::Int((st.data.len() - st.pos.min(st.data.len())) as i64))
        }),
        ("filter", |it| super::filter::filter(it)),
        ("eexec", |it| {
            let src = it.pop()?;
            let data = match &src {
                Obj::File(f) => {
                    let mut st = f.0.borrow_mut();
                    let rest = st.data[st.pos.min(st.data.len())..].to_vec();
                    let (plain, used) = super::filter::eexec(&rest);
                    st.pos += used;
                    plain
                }
                Obj::Str(s, _) => super::filter::eexec(&s.bytes()).0,
                _ => return err("typecheck"),
            };
            it.dstack.push(it.systemdict.clone());
            let r = it.run_file(PsFile::new(Rc::new(data), 0));
            if it.dstack.len() > 2 {
                it.dstack.pop();
            }
            match r {
                Err(Ctl::Error(_)) => Ok(()),
                r => r,
            }
        }),
        ("file", |it| {
            it.pop()?;
            it.pop()?;
            it.push(Obj::File(PsFile::new(Rc::new(Vec::new()), 0)))
        }),
        ("run", |it| it.pop().map(|_| ())),
        ("status", |it| {
            it.pop()?;
            it.push(Obj::Bool(false))
        }),
    ]
}

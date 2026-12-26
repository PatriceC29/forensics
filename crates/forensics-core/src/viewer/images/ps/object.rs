//! PostScript objects (PostScript Language Reference, 3rd ed., §3.3):
//! simple ones by value, composite ones (strings, arrays, dictionaries)
//! shared by reference -- `getinterval` views share their parent's
//! storage, as the language requires.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

pub(super) type Name = Rc<str>;

#[derive(Clone)]
pub(super) struct PsString {
    pub buf: Rc<RefCell<Vec<u8>>>,
    pub start: usize,
    pub len: usize,
}

impl PsString {
    pub fn new(v: Vec<u8>) -> Self {
        let len = v.len();
        PsString {
            buf: Rc::new(RefCell::new(v)),
            start: 0,
            len,
        }
    }
    pub fn bytes(&self) -> Vec<u8> {
        let b = self.buf.borrow();
        b.get(self.start..self.start + self.len)
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }
}

#[derive(Clone)]
pub(super) struct PsArray {
    pub buf: Rc<RefCell<Vec<Obj>>>,
    pub start: usize,
    pub len: usize,
}

impl PsArray {
    pub fn new(v: Vec<Obj>) -> Self {
        let len = v.len();
        PsArray {
            buf: Rc::new(RefCell::new(v)),
            start: 0,
            len,
        }
    }
    pub fn get(&self, i: usize) -> Option<Obj> {
        (i < self.len)
            .then(|| self.buf.borrow().get(self.start + i).cloned())
            .flatten()
    }
    pub fn items(&self) -> Vec<Obj> {
        let b = self.buf.borrow();
        b.get(self.start..self.start + self.len)
            .map(<[Obj]>::to_vec)
            .unwrap_or_default()
    }
}

/// A dictionary key: names (strings are converted to names), numbers,
/// and other objects by identity.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum Key {
    Name(Name),
    Int(i64),
    Bool(bool),
    Other(usize),
}

#[derive(Clone)]
pub(super) struct PsDict(pub Rc<RefCell<HashMap<Key, Obj>>>);

impl PsDict {
    pub fn new() -> Self {
        PsDict(Rc::new(RefCell::new(HashMap::new())))
    }
    pub fn get(&self, k: &Key) -> Option<Obj> {
        self.0.borrow().get(k).cloned()
    }
    pub fn get_name(&self, k: &str) -> Option<Obj> {
        self.get(&Key::Name(Rc::from(k)))
    }
    pub fn put(&self, k: Key, v: Obj) {
        self.0.borrow_mut().insert(k, v);
    }
    pub fn put_name(&self, k: &str, v: Obj) {
        self.put(Key::Name(Rc::from(k)), v);
    }
    pub fn ptr(&self) -> usize {
        Rc::as_ptr(&self.0) as usize
    }
}

/// A file: the program itself, or data decoded through a filter.
#[derive(Clone)]
pub(super) struct PsFile(pub Rc<RefCell<FileState>>);

pub(super) struct FileState {
    pub data: Rc<Vec<u8>>,
    pub pos: usize,
}

impl PsFile {
    pub fn new(data: Rc<Vec<u8>>, pos: usize) -> Self {
        PsFile(Rc::new(RefCell::new(FileState { data, pos })))
    }
}

#[derive(Clone)]
pub(super) enum Obj {
    Null,
    Mark,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(Name, bool),
    Str(PsString, bool),
    Array(PsArray, bool),
    Dict(PsDict),
    Op(u16),
    File(PsFile),
    Save(usize),
    FontId(usize),
}

impl Obj {
    pub fn num(&self) -> Option<f64> {
        match *self {
            Obj::Int(i) => Some(i as f64),
            Obj::Real(r) => Some(r),
            _ => None,
        }
    }

    pub fn is_exec(&self) -> bool {
        matches!(
            self,
            Obj::Name(_, true)
                | Obj::Str(_, true)
                | Obj::Array(_, true)
                | Obj::Op(_)
                | Obj::File(_)
        )
    }

    /// The same object, executable or literal.
    pub fn with_exec(self, exec: bool) -> Obj {
        match self {
            Obj::Name(n, _) => Obj::Name(n, exec),
            Obj::Str(s, _) => Obj::Str(s, exec),
            Obj::Array(a, _) => Obj::Array(a, exec),
            o => o,
        }
    }

    pub fn key(&self) -> Key {
        match self {
            Obj::Name(n, _) => Key::Name(n.clone()),
            Obj::Str(s, _) => Key::Name(Rc::from(String::from_utf8_lossy(&s.bytes()).as_ref())),
            Obj::Int(i) => Key::Int(*i),
            Obj::Real(r) if r.fract() == 0.0 && r.abs() < 1e15 => Key::Int(*r as i64),
            Obj::Bool(b) => Key::Bool(*b),
            Obj::Op(o) => Key::Other(0x1_0000 + usize::from(*o)),
            Obj::Dict(d) => Key::Other(d.ptr()),
            Obj::Array(a, _) => Key::Other(Rc::as_ptr(&a.buf) as usize + a.start),
            Obj::FontId(f) => Key::Other(0x2_0000 + f),
            Obj::Null => Key::Other(1),
            Obj::Mark => Key::Other(2),
            _ => Key::Other(3),
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Obj::Null => "nulltype",
            Obj::Mark => "marktype",
            Obj::Bool(_) => "booleantype",
            Obj::Int(_) => "integertype",
            Obj::Real(_) => "realtype",
            Obj::Name(..) => "nametype",
            Obj::Str(..) => "stringtype",
            Obj::Array(..) => "arraytype",
            Obj::Dict(_) => "dicttype",
            Obj::Op(_) => "operatortype",
            Obj::File(_) => "filetype",
            Obj::Save(_) => "savetype",
            Obj::FontId(_) => "fonttype",
        }
    }

    /// Equality as `eq` sees it.
    pub fn ps_eq(&self, o: &Obj) -> bool {
        match (self, o) {
            (a, b) if a.num().is_some() && b.num().is_some() => a.num() == b.num(),
            (Obj::Str(a, _), Obj::Str(b, _)) => a.bytes() == b.bytes(),
            (Obj::Name(a, _), Obj::Str(b, _)) | (Obj::Str(b, _), Obj::Name(a, _)) => {
                a.as_bytes() == b.bytes().as_slice()
            }
            (Obj::Name(a, _), Obj::Name(b, _)) => a == b,
            (Obj::Bool(a), Obj::Bool(b)) => a == b,
            (Obj::Null, Obj::Null) | (Obj::Mark, Obj::Mark) => true,
            (Obj::Array(a, _), Obj::Array(b, _)) => {
                Rc::ptr_eq(&a.buf, &b.buf) && a.start == b.start && a.len == b.len
            }
            (Obj::Dict(a), Obj::Dict(b)) => a.ptr() == b.ptr(),
            (Obj::Op(a), Obj::Op(b)) => a == b,
            (Obj::FontId(a), Obj::FontId(b)) => a == b,
            _ => false,
        }
    }
}

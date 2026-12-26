//! `NSKeyedArchiver` archives, read by reference: a property list holding a flat
//! list of objects (`$objects`) that point to each other by `UID`, and the roots
//! (`$top`). The one place that knows how an archive is laid out -- the viewer
//! (`viewer::plist::archive`, which lays the whole object graph out as a tree),
//! the macOS artefact readers (`artifacts::macos::usage`) and Apple Mail's
//! account settings (`mail::apple_mail`) each read it through this.

use plist::Value;

/// Whether `doc` is an archive.
pub(crate) fn is_archive(doc: &Value) -> bool {
    KeyedArchive::new(doc).is_some()
}

/// The objects of an archive, to follow its references.
pub(crate) struct KeyedArchive<'a> {
    objects: &'a [Value],
    top: &'a plist::Dictionary,
}

impl<'a> KeyedArchive<'a> {
    /// The archive `doc` is: written by `NSKeyedArchiver`, with its objects
    /// and its roots.
    pub(crate) fn new(doc: &'a Value) -> Option<Self> {
        let d = doc.as_dictionary()?;
        (d.get("$archiver").and_then(Value::as_string) == Some("NSKeyedArchiver")).then_some(())?;
        Some(KeyedArchive {
            objects: d.get("$objects")?.as_array()?,
            top: d.get("$top")?.as_dictionary()?,
        })
    }

    /// The roots, by name (`root` for most archives).
    pub(crate) fn top(&self) -> &'a plist::Dictionary {
        self.top
    }

    /// The `root` of the archive, as stored (usually a reference).
    pub(crate) fn root(&self) -> Option<&'a Value> {
        self.top.get("root")
    }

    /// Object number `uid`, if the archive has one.
    pub(crate) fn object(&self, uid: u64) -> Option<&'a Value> {
        self.objects.get(usize::try_from(uid).ok()?)
    }

    /// What a reference points to (a value that isn't one is itself).
    pub(crate) fn get(&self, v: &'a Value) -> &'a Value {
        match v {
            Value::Uid(u) => self.object(u.get()).unwrap_or(v),
            _ => v,
        }
    }

    /// The fields of an object: an `NSDictionary` (`NS.keys`/`NS.objects`) or an
    /// object with its own named fields.
    pub(crate) fn fields(&self, v: &'a Value) -> Vec<(&'a str, &'a Value)> {
        let Some(d) = self.get(v).as_dictionary() else {
            return Vec::new();
        };
        if let (Some(keys), Some(vals)) = (
            d.get("NS.keys").and_then(Value::as_array),
            d.get("NS.objects").and_then(Value::as_array),
        ) {
            return keys
                .iter()
                .zip(vals)
                .filter_map(|(k, v)| Some((self.get(k).as_string()?, v)))
                .collect();
        }
        d.iter()
            .filter(|(k, _)| !k.starts_with('$'))
            .map(|(k, v)| (k.as_str(), v))
            .collect()
    }

    pub(crate) fn field(&self, v: &'a Value, name: &str) -> Option<&'a Value> {
        self.fields(v)
            .into_iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| self.get(v))
    }

    /// The elements of an array object (`NS.objects`).
    pub(crate) fn list(&self, v: &'a Value) -> Vec<&'a Value> {
        match self.get(v) {
            Value::Array(a) => a.iter().collect(),
            Value::Dictionary(d) => d
                .get("NS.objects")
                .and_then(Value::as_array)
                .map(|a| a.iter().collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// The name of an object's class (`BackgroundLoginItem`...).
    pub(crate) fn class_name(&self, v: &'a Value) -> Option<&'a str> {
        let class = self.get(self.get(v).as_dictionary()?.get("$class")?);
        class.as_dictionary()?.get("$classname")?.as_string()
    }

    /// A string, or an `NSString`/`NSURL` object holding one.
    pub(crate) fn string(&self, v: Option<&'a Value>) -> Option<String> {
        match self.get(v?) {
            Value::String(s) => Some(s.clone()),
            Value::Dictionary(d) => d
                .get("NS.string")
                .or_else(|| d.get("NS.relative"))
                .map(|s| self.get(s))
                .and_then(Value::as_string)
                .map(String::from),
            _ => None,
        }
    }

    /// The bytes of a data object (`NSData`, `NS.data`).
    pub(crate) fn data(&self, v: Option<&'a Value>) -> Option<&'a [u8]> {
        match self.get(v?) {
            Value::Data(b) => Some(b),
            Value::Dictionary(d) => self.get(d.get("NS.data")?).as_data(),
            _ => None,
        }
    }
}

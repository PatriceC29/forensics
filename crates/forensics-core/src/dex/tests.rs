use super::*;

fn uleb_bytes(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// A DEX file of one class `Lcom/x/Model;` (final) with the instance fields `alpha` (int) and
/// `beta` (a String, transient), and one class of another package.
fn tiny_dex(magic: &[u8]) -> Vec<u8> {
    // Strings, sorted as a DEX sorts them.
    let strings = [
        "I",
        "Lcom/other/Thing;",
        "Lcom/x/Model;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "alpha",
        "beta",
    ];
    // Types: indexes into the strings.
    let types: [u32; 5] = [0, 1, 2, 3, 4];
    // Fields: (class type, field type, name string).
    let fields: [(u16, u16, u32); 2] = [(2, 0, 5), (2, 4, 6)];
    let header = 0x70usize;
    let string_ids = header;
    let type_ids = string_ids + 4 * strings.len();
    let field_ids = type_ids + 4 * types.len();
    let class_defs = field_ids + 8 * fields.len();
    let data = class_defs + 32 * 2;
    let mut d = vec![0u8; data];
    d[..magic.len()].copy_from_slice(magic);
    let mut tail: Vec<u8> = Vec::new();
    let mut string_offs = Vec::new();
    for s in strings {
        string_offs.push((data + tail.len()) as u32);
        tail.extend(uleb_bytes(s.len() as u32));
        tail.extend(s.as_bytes());
        tail.push(0);
    }
    let class_data = (data + tail.len()) as u32;
    // 0 statics, 2 instance fields, no methods; field 0 public, field 1 (diff 1) transient.
    for v in [0u32, 2, 0, 0, 0, 0x1, 1, 0x80] {
        tail.extend(uleb_bytes(v));
    }
    let put = |d: &mut Vec<u8>, at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut d, 56, strings.len() as u32);
    put(&mut d, 60, string_ids as u32);
    put(&mut d, 64, types.len() as u32);
    put(&mut d, 68, type_ids as u32);
    put(&mut d, 80, fields.len() as u32);
    put(&mut d, 84, field_ids as u32);
    put(&mut d, 96, 2);
    put(&mut d, 100, class_defs as u32);
    for (i, o) in string_offs.iter().enumerate() {
        put(&mut d, string_ids + 4 * i, *o);
    }
    for (i, t) in types.iter().enumerate() {
        put(&mut d, type_ids + 4 * i, *t);
    }
    for (i, (c, t, n)) in fields.iter().enumerate() {
        let at = field_ids + 8 * i;
        d[at..at + 2].copy_from_slice(&c.to_le_bytes());
        d[at + 2..at + 4].copy_from_slice(&t.to_le_bytes());
        put(&mut d, at + 4, *n);
    }
    // Class 0: Lcom/x/Model; final, extends Object, with its class data.
    put(&mut d, class_defs, 2);
    put(&mut d, class_defs + 4, 0x11);
    put(&mut d, class_defs + 8, 3);
    put(&mut d, class_defs + 24, class_data);
    // Class 1: Lcom/other/Thing;, no superclass, no data.
    put(&mut d, class_defs + 32, 1);
    put(&mut d, class_defs + 40, u32::MAX);
    d.extend(tail);
    d
}

#[test]
fn a_classes_fields_are_read_with_their_types_and_flags() {
    let dex = tiny_dex(b"dex\n035\0");
    let c = classes(&dex, &["Lcom/x/"]);
    assert_eq!(c.len(), 1);
    let m = &c["Lcom/x/Model;"];
    assert_eq!(m.access, 0x11);
    assert_eq!(m.superclass.as_deref(), Some("Ljava/lang/Object;"));
    assert_eq!(
        m.fields,
        vec![
            ("alpha".to_string(), "I".to_string(), 0x1),
            ("beta".to_string(), "Ljava/lang/String;".to_string(), 0x80)
        ]
    );
    let all = classes(&dex, &["L"]);
    assert_eq!(all["Lcom/other/Thing;"].superclass, None);
}

#[test]
fn damaged_files_never_panic() {
    let dex = tiny_dex(b"dex\n035\0");
    for cut in [0, 8, 0x70, 0x90, dex.len() / 2, dex.len() - 3] {
        let _ = classes(&dex[..cut], &["L"]);
    }
    let mut bad = dex.clone();
    bad[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(classes(&bad, &["L"]).is_empty());
    let mut odd = dex.clone();
    for b in odd.iter_mut().skip(0x70).step_by(7) {
        *b ^= 0x5a;
    }
    let _ = classes(&odd, &["L"]);
    // A vdex whose compact DEX magic points at nothing readable.
    let mut vdex = b"vdex021\0".to_vec();
    vdex.extend(b"cdex001\0");
    vdex.extend([0xffu8; 40]);
    assert!(classes(&vdex, &["L"]).is_empty());
}

/// A real file (`FORENSICS_DEX`: a `base.vdex` or a `classes.dex`): the classes of `FORENSICS_DEX_PREFIX`.
#[test]
#[ignore]
fn real_dex_classes() {
    let Ok(path) = std::env::var("FORENSICS_DEX") else {
        return;
    };
    let prefix = std::env::var("FORENSICS_DEX_PREFIX")
        .unwrap_or_else(|_| "Lcom/discord/models/domain/ModelMessage;".into());
    let c = classes(&std::fs::read(path).unwrap(), &[&prefix]);
    for (n, f) in &c {
        println!("{n} {:x} {:?}", f.access, f.superclass);
        for (name, t, a) in &f.fields {
            println!("    {name} {t} {a:x}");
        }
    }
}

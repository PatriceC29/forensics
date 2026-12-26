use super::super::Run;
use super::*;

/// 2026-03-01 08:00:00 UTC.
pub(in super::super) const EIGHT: i64 = 1_772_352_000_000;

/// The words of a parcel being written.
#[derive(Default, Clone)]
struct Words(Vec<u8>);

impl Words {
    /// The low 32 bits.
    fn int(&mut self, v: i64) -> &mut Self {
        self.0.extend((v as i32).to_le_bytes());
        self
    }

    fn long(&mut self, v: i64) -> &mut Self {
        self.0.extend(v.to_le_bytes());
        self
    }

    fn zeros(&mut self, words: usize) -> &mut Self {
        self.0.extend(vec![0; 4 * words]);
        self
    }

    fn string(&mut self, s: &str) -> &mut Self {
        self.int(s.len() as i64);
        let units = s.encode_utf16().chain([0]);
        self.0.extend(units.flat_map(u16::to_le_bytes));
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }
}

/// The battery at a moment: percentage, `BATTERY_STATUS_…` (2 charging, 3 discharging, 5 full), plug
/// (0 none, 1 AC, 2 USB, 3 wireless), tenths of a degree.
pub(in super::super) type Battery = (i64, i64, i64, i64);

/// A history as a version of Android writes it.
#[derive(Clone)]
pub(in super::super) struct Writer {
    layout: Layout,
    /// The version as it is written, its maker's part too.
    number: u32,
    words: Words,
    time: i64,
    now: Battery,
    states2: i64,
}

impl Writer {
    pub(in super::super) fn new(number: u32) -> Self {
        Self::with(number, layouts(number)[0])
    }

    fn with(number: u32, layout: Layout) -> Self {
        Writer {
            layout,
            number,
            words: Words::default(),
            time: 5_000,
            now: (0, 0, 0, 0),
            states2: 0,
        }
    }

    /// The bits that say what no step can be.
    fn furthest(&self) -> i64 {
        (1 << self.layout.time) - 1
    }

    /// A record that says everything: `what` happened, and what the clock says then.
    fn whole(&mut self, what: i64, now: Battery, clock: Option<i64>) -> &mut Self {
        (self.now, self.states2) = (now, 0);
        let (level, status, plug, temperature) = now;
        let plug = [0, 1, 2, 4][plug as usize];
        let modern = if self.layout.version >= 186 { 4 } else { 0 };
        let first = self.furthest() - 2;
        let w = &mut self.words;
        w.int(first).long(self.time);
        w.int(what | level << 8 | status << 16 | 2 << 20 | plug << 24 | 1 << 28);
        w.int(temperature | 3_900 << 16);
        w.zeros(self.layout.full).int(2_000).zeros(modern).zeros(2);
        w.string("*alarm*").int(1_000);
        if let Some(clock) = clock {
            w.long(clock);
        }
        self
    }

    /// The clock is set, or a new history begins.
    pub(in super::super) fn clock(&mut self, clock: i64, now: Battery) -> &mut Self {
        self.whole(7, now, Some(clock))
    }

    /// The clock is set, `ms` later.
    pub(in super::super) fn set(&mut self, ms: i64, clock: i64) -> &mut Self {
        let now = self.now;
        self.step(ms, now).whole(5, now, Some(clock))
    }

    /// The next file of the folder: its counter goes on, and the clock says `clock`.
    pub(in super::super) fn next(&self, clock: i64) -> Self {
        let words = Words::default();
        let mut w = Writer {
            words,
            ..self.clone()
        };
        w.clock(clock, self.now);
        w
    }

    /// The phone is stopped, five seconds later.
    pub(in super::super) fn stop(&mut self) -> &mut Self {
        self.time += 5_000;
        self.whole(8, self.now, None)
    }

    /// The phone is started again, not knowing the time yet.
    pub(in super::super) fn restart(&mut self) -> &mut Self {
        self.time = 900;
        self.whole(4, (0, 0, 0, 0), None)
    }

    /// `ms` later, what changed, with all that a record may have beside.
    pub(in super::super) fn step(&mut self, ms: i64, now: Battery) -> &mut Self {
        let (layout, was, furthest) = (self.layout, self.now, self.furthest());
        (self.time, self.now) = (self.time + ms, now);
        let leveled = (was.0, was.3) != (now.0, now.3);
        let stated = (was.1, was.2) != (now.1, now.2);
        let details = leveled && stated;
        let mut first = if ms < furthest - 2 { ms } else { furthest - 1 };
        for (on, flag) in [
            (leveled, 0x8_0000),
            (
                stated,
                0x10_0000 | 0x20_0000 | 0x40_0000 | 0x80_0000 | 0x100_0000,
            ),
            (stated && layout.flagged[0] > 0, 0x4_0000),
            (stated && layout.flagged[1] > 0, 0x2_0000),
        ] {
            first |= if on { flag } else { 0 };
        }
        let w = &mut self.words;
        w.int(first);
        if ms >= furthest - 2 {
            w.int(ms);
        }
        if leveled {
            let details = i64::from(details);
            if layout.version < 214 {
                w.int(now.0 << 25 | now.3 << 15 | 3_900 << 1 | details);
            } else if (now.3 - was.3).abs() < 256 {
                w.int((now.0 - was.0) << 24 | ((now.3 - was.3) & 0x1FF) << 15 | details);
            } else {
                w.int((now.0 - was.0) << 24 | 2 | details);
                w.int(now.3 << 16 | 3_900);
            }
        }
        if stated {
            w.zeros(layout.flagged[0] + layout.flagged[1]);
            w.int(now.1 << 29 | now.2 << 24);
            self.states2 = 0x2_0000;
            w.int(self.states2);
            // A lock held whose name is new, and none; an event known by its name.
            let new = if layout.version >= 208 { 0x8000 } else { 0 };
            for word in [0xFFFF_0000 | new | 3, (new | 4) << 16 | 7] {
                w.int(word);
                if new != 0 {
                    w.string("com.example").int(10_100);
                }
            }
        }
        if details {
            w.zeros(17);
            match layout.version {
                ..200 => w.string("usr").string("state"),
                200..214 => w.string("state"),
                // Bytes, not UTF-16: five, a zero, two to fill the word.
                _ => w.int(5).int(0x7472_6175).int(0x65),
            };
        }
        if stated {
            w.int(2_100);
        }
        if layout.version >= 186 {
            w.zeros(4);
        }
        if layout.trailing {
            w.int(0b1000_0111).zeros(5);
        }
        if layout.version >= 209 && self.states2 != 0 {
            if !stated {
                w.int(0);
            } else if layout.version == 209 {
                // The consumers' names, then what they took: numbers of seven bits a byte.
                w.int(0b1111).int(2);
                w.int(0).int(0).string("cpu").int(1).int(0).string("gps");
                w.int(0x05_FFFF);
                w.int(1).string("cpu").int(10_100).int(9);
            } else {
                w.int(0b111)
                    .int(1)
                    .int(9)
                    .string("power")
                    .int(1)
                    .int(0)
                    .string("cpu");
                w.int(8).int(0x4C44_4E42).long(1);
                if layout.version >= 214 {
                    w.int(1);
                }
                w.int(8).long(7);
                w.int(0x8000_0001).int(10_100);
            }
        }
        self
    }

    /// Plugged into a computer then a charger, full, unplugged; put off, and on again.
    fn story(&mut self) -> &mut Self {
        self.clock(EIGHT, (40, 3, 0, 251));
        self.step(60_000, (39, 3, 0, 251));
        self.step(600_000, (39, 2, 2, 251));
        self.step(10, (39, 2, 1, 251));
        self.step(3_600_000, (100, 5, 1, 520));
        self.step(1_800_000, (100, 3, 0, 300));
        self.stop().restart();
        self.whole(5, (0, 0, 0, 0), Some(EIGHT + 3 * 3_600_000));
        self.step(100, (97, 3, 0, 220))
    }

    fn heading(&self) -> Words {
        let mut w = Words::default();
        w.int(self.number.into()).long(EIGHT);
        if self.layout.version >= 214 {
            w.long(EIGHT + 1).long(0);
        }
        w.int(self.words.0.len() as i64);
        w.0.extend(&self.words.0);
        w
    }

    /// The file of `battery-history/` that holds it.
    pub(in super::super) fn file(&self) -> Vec<u8> {
        self.heading().0
    }

    /// `batterystats-checkin.bin`: this history, the last of a cycle, and those `before` it.
    pub(in super::super) fn summary(&self, before: &[&Writer]) -> Vec<u8> {
        let mut w = Words::default();
        w.int(self.number.into()).int(1);
        w.0.extend(self.heading().0);
        let counted = self.layout.version < 214;
        if counted {
            w.int(before.len() as i64);
        }
        for older in before {
            if !counted {
                w.int(1);
            }
            let file = older.file();
            w.int(file.len() as i64);
            w.0.extend(file);
        }
        if !counted {
            w.int(0);
        }
        // What the system counted, after it.
        w.zeros(30);
        w.0
    }
}

fn packed(file: &[u8], mark: &[u8]) -> Vec<u8> {
    let mut out = mark.to_vec();
    out.extend((file.len() as u32).to_be_bytes());
    if mark == PARCEL {
        out.extend(file);
        return out;
    }
    let mut gz = flate2::write::GzEncoder::new(out, Default::default());
    std::io::Write::write_all(&mut gz, file).unwrap();
    gz.finish().unwrap()
}

/// Every file `story` is written in, by the version that writes it.
fn stories() -> Vec<(String, &'static str, Vec<u8>)> {
    let folder = "/data/system/battery-history/1.bh";
    let mut out = Vec::new();
    // Android 10, 12, 14, 15, 16; One UI 5, 7 and 8.5; one of Samsung's before them, by trial.
    let mut all: Vec<Writer> = [186, 200, 209, 210, 214, 0xC_00D1, 0xE_00D2, 0x15_00D6]
        .map(Writer::new)
        .into();
    all.push(Writer::with(0x9_00D0, layouts(0x9_00D0)[1]));
    for w in &mut all {
        let file = w.story().file();
        let number = w.number;
        if w.layout.version >= 214 {
            out.push((format!("{number:x} parcel"), folder, packed(&file, PARCEL)));
            out.push((
                format!("{number:x} gzip"),
                folder,
                packed(&file, COMPRESSED),
            ));
        }
        out.push((format!("{number:x}"), folder, file));
        out.push((
            format!("{number:x} summary"),
            "/data/system/batterystats-checkin.bin",
            w.summary(&[]),
        ));
    }
    // Android 9 keeps the names first.
    let mut w = Writer::new(177);
    w.story();
    let mut nine = Words::default();
    nine.int(177)
        .long(EIGHT)
        .int(1)
        .int(3)
        .string("*alarm*")
        .int(1_000);
    nine.int(w.words.0.len() as i64).0.extend(&w.words.0);
    out.push(("177".into(), "/data/system/batterystats.bin", nine.0));
    out
}

fn runs(file: &[u8], path: &Arc<str>) -> Result<Vec<Run>, String> {
    told(file, path).map(|told| told.runs)
}

#[test]
fn every_version_of_android_tells_the_same() {
    for (version, path, file) in stories() {
        let runs = runs(&file, &path.into()).unwrap_or_else(|e| panic!("{version}: {e}"));
        let told: Vec<Vec<_>> = runs
            .iter()
            .map(|run| {
                let of = |r: &Reading| (r.at - EIGHT, r.level, r.plug, r.full, r.temperature);
                run.readings.iter().map(of).collect()
            })
            .collect();
        let (out, usb, ac) = (Some(Plug::Out), Some(Plug::Usb), Some(Plug::Ac));
        let day = vec![
            (0, 40, out, false, Some(251)),
            (60_000, 39, out, false, Some(251)),
            (660_000, 39, usb, false, Some(251)),
            (660_010, 39, ac, false, Some(251)),
            (4_260_010, 100, ac, true, Some(520)),
            (6_060_010, 100, out, false, Some(300)),
            (6_065_010, 100, out, false, Some(300)),
        ];
        assert_eq!(
            told,
            [day, vec![(10_800_100, 97, out, false, Some(220))]],
            "{version}"
        );
        let marked = runs.iter().flat_map(|run| &run.readings);
        let marked = marked.filter(|r| r.stopped || r.started);
        let marked: Vec<_> = marked.map(|r| (r.at - EIGHT, r.stopped)).collect();
        assert_eq!(
            marked,
            [(6_065_010, true), (10_800_100, false)],
            "{version}"
        );
    }
}

/// Another history's bytes, or a layout nobody knows: said, never guessed.
#[test]
fn a_history_that_cannot_be_read_says_so() {
    let read = |path: &str, file: &[u8]| runs(file, &path.into()).map(|r| r.len());
    let folder = "/data/system/battery-history/1.bh";
    let file = Writer::new(210).story().file();
    assert_eq!(
        read(folder, b"no parcel"),
        Err("not a battery history".into())
    );
    assert_eq!(
        read(folder, &file[..file.len() - 4]),
        Err("not a battery history".into())
    );
    // One word more in each record.
    let mut layout = layouts(210)[0];
    layout.full = 1;
    let other = Writer::with(210, layout).story().file();
    assert_eq!(
        read(folder, &other),
        Err("battery history: layout 210 not known".into())
    );
    // It does not begin by saying everything; the number its last record ends with is none.
    let headless = Writer::new(200).step(1_000, (50, 3, 0, 250)).file();
    let mut wrong = Writer::new(200).story().file();
    let end = wrong.len() - 4;
    wrong[end] = 1;
    for bad in [headless, wrong] {
        assert_eq!(
            read(folder, &bad),
            Err("battery history: layout 200 not known".into())
        );
    }
    // No history in the summary: since Android 10 it is in the folder.
    let mut empty = Words::default();
    empty.int(210).int(0).zeros(9);
    assert_eq!(read("/data/system/batterystats.bin", &empty.0), Ok(0));
}

#[test]
fn a_damaged_history_never_panics() {
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    for (_, path, file) in stories() {
        for round in 0..400 {
            let mut bad = file.clone();
            for _ in 0..1 + round % 4 {
                let at = random(bad.len());
                bad[at] = random(256) as u8;
            }
            if round % 3 == 0 {
                bad.truncate(random(bad.len()));
            }
            let _ = runs(&bad, &path.into());
        }
    }
}

/// Every bit of an index is its own until Android 13, whose highest says that a name follows.
#[test]
fn a_name_follows_its_index_since_android_13_only() {
    for (version, index, name) in [
        (200, 0x7FFF, false),
        (200, 0x8001, false),
        (208, 0x8001, true),
    ] {
        let mut w = Writer::new(version);
        w.clock(EIGHT, (50, 3, 0, 250));
        w.words.int(0x80_0000 | 1_000).int(index << 16 | 7);
        if name {
            w.words.string("com.example").int(10_100);
        }
        w.words.zeros(4);
        let read = runs(&w.file(), &"/data/system/battery-history/1.bin".into()).unwrap();
        let read: Vec<_> = read.iter().flat_map(|run| &run.readings).collect();
        let read: Vec<_> = read.iter().map(|r| (r.at, r.level)).collect();
        assert_eq!(
            read,
            [(EIGHT, 50), (EIGHT + 1_000, 50)],
            "{version} {index:x}"
        );
    }
}

/// A history of Android 9 that was full begins again: it says so before the clock.
#[test]
fn a_history_that_was_full_is_read() {
    let mut w = Writer::new(177);
    w.whole(6, (50, 3, 0, 250), None);
    w.clock(EIGHT, (50, 3, 0, 250));
    w.step(1_000, (49, 3, 0, 250));
    let mut file = Words::default();
    file.int(177).long(EIGHT).int(0).int(w.words.0.len() as i64);
    file.0.extend(w.words.0);
    let read = runs(&file.0, &"/data/system/batterystats.bin".into()).unwrap();
    let read: Vec<_> = read.iter().flat_map(|run| &run.readings).collect();
    let read: Vec<_> = read.iter().map(|r| (r.at, r.level)).collect();
    assert_eq!(read, [(EIGHT, 50), (EIGHT + 1_000, 49)]);
}

/// What the phone could not read of its own history when it wrote it is empty: the rest is read, what
/// is missing is said, and nothing goes on across it.
#[test]
fn a_fragment_missing_from_a_summary_leaves_the_others() {
    let one = |at: i64, level: i64| {
        let mut w = Writer::new(210);
        w.clock(at, (level, 2, 1, 250));
        w
    };
    let (first, last) = (one(EIGHT, 40), one(EIGHT + 3_600_000, 60));
    let mut file = Words::default();
    file.int(210).int(1);
    file.0.extend(last.heading().0);
    file.int(2);
    let bytes = first.file();
    file.int(bytes.len() as i64);
    file.0.extend(&bytes);
    file.0.resize(file.0.len().next_multiple_of(4), 0);
    let whole = file.clone();
    file.int(0);
    let read = |file: &Words| {
        let path = "/data/system/batterystats-checkin.bin".into();
        let (read, said) = crate::job::noting_left_out(|| runs(&file.0, &path));
        let of = |run: &Run| (run.readings[0].level, run.follows);
        (read.unwrap().iter().map(of).collect::<Vec<_>>(), said)
    };
    assert_eq!(
        read(&file),
        (
            vec![(40, false), (60, false)],
            vec!["a fragment of the history is missing".to_string()]
        )
    );
    // The file stops where the second one should be.
    let cut = vec!["the file is cut short".to_string()];
    assert_eq!(read(&whole), (vec![(40, false), (60, false)], cut));
}

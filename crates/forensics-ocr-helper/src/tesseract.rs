//! Tesseract through its C API (`capi.h`), the library loaded at run time.

use std::ffi::{c_char, c_int, c_void, CStr, CString};

use libloading::Library;

use crate::engine::Engine;

type Create = unsafe extern "C" fn() -> *mut c_void;
type Init3 = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
type SetPageSegMode = unsafe extern "C" fn(*mut c_void, c_int);
type SetVariable = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
type SetImage = unsafe extern "C" fn(*mut c_void, *const u8, c_int, c_int, c_int, c_int);
type GetText = unsafe extern "C" fn(*mut c_void) -> *mut c_char;
type MeanConf = unsafe extern "C" fn(*mut c_void) -> c_int;
type DeleteText = unsafe extern "C" fn(*const c_char);
type Clear = unsafe extern "C" fn(*mut c_void);
type End = unsafe extern "C" fn(*mut c_void);
type Version = unsafe extern "C" fn() -> *const c_char;

/// `PSM_AUTO`: a page of any layout, without orientation detection.
const PSM_AUTO: c_int = 3;

pub struct Tesseract {
    // The library must outlive the pointers taken from it.
    _lib: Library,
    handle: *mut c_void,
    set_variable: SetVariable,
    set_image: SetImage,
    get_text: GetText,
    mean_conf: MeanConf,
    delete_text: DeleteText,
    clear: Clear,
    end: End,
    version: String,
    languages: String,
}

/// Windows: the libraries Tesseract needs are looked for beside it, not
/// beside this program (`LOAD_WITH_ALTERED_SEARCH_PATH`).
#[cfg(windows)]
unsafe fn open(lib: &str) -> Result<Library, libloading::Error> {
    use libloading::os::windows::{Library as WinLibrary, LOAD_WITH_ALTERED_SEARCH_PATH};
    WinLibrary::load_with_flags(lib, LOAD_WITH_ALTERED_SEARCH_PATH).map(Into::into)
}

#[cfg(not(windows))]
unsafe fn open(lib: &str) -> Result<Library, libloading::Error> {
    Library::new(lib)
}

impl Tesseract {
    pub fn load(lib: &str, tessdata: &str, languages: &str) -> Result<Tesseract, String> {
        // SAFETY: loading the library runs its initialisers; it is the engine
        // the application ships, named by the application.
        let library = unsafe { open(lib) }.map_err(|e| {
            // libloading's message leaves out the system's reason.
            let why = std::error::Error::source(&e).map(|s| format!(" ({s})"));
            format!("{lib}: {e}{}", why.unwrap_or_default())
        })?;
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                // SAFETY: the symbol is Tesseract's C API function of this
                // name and signature (capi.h); the pointer is copied out and
                // the library kept alive beside it.
                let s: libloading::Symbol<$ty> =
                    unsafe { library.get(concat!($name, "\0").as_bytes()) }
                        .map_err(|e| format!("{}: {e}", $name))?;
                *s
            }};
        }
        let create: Create = sym!("TessBaseAPICreate", Create);
        let init3: Init3 = sym!("TessBaseAPIInit3", Init3);
        let set_psm: SetPageSegMode = sym!("TessBaseAPISetPageSegMode", SetPageSegMode);
        let set_variable: SetVariable = sym!("TessBaseAPISetVariable", SetVariable);
        let set_image: SetImage = sym!("TessBaseAPISetImage", SetImage);
        let get_text: GetText = sym!("TessBaseAPIGetUTF8Text", GetText);
        let mean_conf: MeanConf = sym!("TessBaseAPIMeanTextConf", MeanConf);
        let delete_text: DeleteText = sym!("TessDeleteText", DeleteText);
        let clear: Clear = sym!("TessBaseAPIClear", Clear);
        let end: End = sym!("TessBaseAPIEnd", End);
        let version: Version = sym!("TessVersion", Version);

        // Read from the current folder: Tesseract adds "/fra.traineddata" to the folder it is
        // given and opens that with `fopen`, and Windows takes neither a `/` in a verbatim path
        // (`\\?\F:\...`, what Tauri gives for the application's resources) nor UTF-8 in `fopen`
        // (a folder with an accent).
        std::env::set_current_dir(tessdata).map_err(|e| format!("{tessdata}: {e}"))?;
        let data = c"./";
        let langs = CString::new(languages).map_err(|e| e.to_string())?;
        // SAFETY: the C API called as capi.h documents; `handle` is checked.
        unsafe {
            let handle = create();
            if handle.is_null() {
                return Err("TessBaseAPICreate returned null".into());
            }
            if init3(handle, data.as_ptr(), langs.as_ptr()) != 0 {
                end(handle);
                return Err(format!(
                    "the language data {languages} could not be loaded from {tessdata}"
                ));
            }
            set_psm(handle, PSM_AUTO);
            let v = version();
            let version = if v.is_null() {
                String::new()
            } else {
                CStr::from_ptr(v).to_string_lossy().into_owned()
            };
            Ok(Tesseract {
                _lib: library,
                handle,
                set_variable,
                set_image,
                get_text,
                mean_conf,
                delete_text,
                clear,
                end,
                version,
                languages: languages.to_string(),
            })
        }
    }
}

impl Engine for Tesseract {
    fn name(&self) -> String {
        format!("Tesseract {}", self.version)
    }

    fn languages(&self) -> String {
        self.languages.clone()
    }

    fn recognize(
        &mut self,
        width: u32,
        height: u32,
        dpi: u32,
        gray: &[u8],
    ) -> Result<(String, i32), String> {
        if gray.len() as u64 != u64::from(width) * u64::from(height) {
            return Err("pixels do not match the size".into());
        }
        let (w, h) = (
            c_int::try_from(width).map_err(|_| "picture too wide")?,
            c_int::try_from(height).map_err(|_| "picture too tall")?,
        );
        // SAFETY: the C API as capi.h documents; `gray` outlives the call that
        // reads it (SetImage keeps the pointer until Clear, called below).
        unsafe {
            let dpi_value = CString::new(if dpi > 0 { dpi } else { 300 }.to_string())
                .map_err(|e| e.to_string())?;
            (self.set_variable)(
                self.handle,
                c"user_defined_dpi".as_ptr(),
                dpi_value.as_ptr(),
            );
            (self.set_image)(self.handle, gray.as_ptr(), w, h, 1, w);
            let raw = (self.get_text)(self.handle);
            if raw.is_null() {
                (self.clear)(self.handle);
                return Err("the engine gave no text".into());
            }
            let text = CStr::from_ptr(raw).to_string_lossy().into_owned();
            (self.delete_text)(raw);
            let confidence = (self.mean_conf)(self.handle);
            (self.clear)(self.handle);
            Ok((text, confidence))
        }
    }
}

impl Drop for Tesseract {
    fn drop(&mut self) {
        // SAFETY: `handle` came from TessBaseAPICreate and is ended once.
        unsafe { (self.end)(self.handle) };
    }
}

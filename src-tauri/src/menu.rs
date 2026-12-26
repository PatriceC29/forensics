//! Native OS-managed menu (macOS menu bar, Windows/Linux window menu bar) —
//! replaces the custom in-webview menu bar that used to duplicate this.
//! Menu items with app-specific behavior (as opposed to the predefined
//! platform ones like Cut/Copy, which the OS handles directly) carry a
//! stable id. Quit/Minimize/Maximize are handled here in the backend; every
//! other custom item is forwarded to the frontend as a single shared
//! `menu://action` event carrying the id as payload, listened for once in
//! `ui/src/components/layout/AppShell.tsx`.

use tauri::menu::{Menu, MenuEvent, MenuItemBuilder, MenuItemKind, Submenu, SubmenuBuilder};
use tauri::{AppHandle, Emitter, Manager, Runtime};

// Stable ids for the File submenu itself and the three case-scoped items
// inside it -- needed so `set_case_menu_enabled` (called from
// `case_commands.rs` on every open/close) can find them again at runtime,
// since `Menu::get`/`Submenu::get` only search one level of nesting (the
// submenu holding the target item must be looked up by id first).
const FILE_SUBMENU_ID: &str = "menu-file";
const SAVE_CASE_ID: &str = "menu-save-case";
const CLOSE_CASE_ID: &str = "menu-close-case";
const CLOSE_CASE_DISCARD_ID: &str = "menu-close-case-discard";
const COMPACT_CASE_ID: &str = "menu-compact-case";
// The submenus that only make sense with a case open, whole: every one of their
// items, at any depth, is enabled and disabled with it (`set_case_menu_enabled`).
const SOURCE_SUBMENU_ID: &str = "menu-source";
const TREATMENTS_SUBMENU_ID: &str = "menu-treatments";
/// "Recherche": the raw search of the sources' bytes, the content search, and
/// the content index the latter reads less with.
const SEARCH_SUBMENU_ID: &str = "menu-search";
/// "Outils": application-level tools, usable with or without a case.
const HASH_DATABASES_ID: &str = "menu-hash-databases";
const PERCEPTUAL_DATABASES_ID: &str = "menu-perceptual-databases";
/// "À propos" (a custom item: the predefined one only shows the OS's own
/// minimal panel).
const ABOUT_ID: &str = "menu-about";

/// The ~15 custom labels in this file are a small, closed set, so a plain
/// inline lookup is enough — no need for a Rust i18n crate, and no need to
/// duplicate these into the frontend's JSON catalogs (`ui/src/i18n/`),
/// which would just be a second source of truth for the same strings.
/// Anything other than `"en"` (including a language the frontend catalogs
/// support but this list doesn't) falls back to French. **No label ends with
/// "…"**, here or in the interface's own context menus (user's rule, 2026-12-22).
fn t(lang: &str, fr: &'static str, en: &'static str) -> &'static str {
    if lang == "en" {
        en
    } else {
        fr
    }
}

pub fn build<R: Runtime>(handle: &AppHandle<R>, lang: &str) -> tauri::Result<Menu<R>> {
    // Disabled at construction time -- no case is open yet at startup, and
    // every other path that can leave a case closed (`close_case` below)
    // disables them again via `set_case_menu_enabled`, so this initial
    // state is never observably wrong.
    let save_case_item =
        MenuItemBuilder::with_id(SAVE_CASE_ID, t(lang, "Enregistrer le cas", "Save the case"))
            .enabled(false)
            .build(handle)?;
    let close_case_item =
        MenuItemBuilder::with_id(CLOSE_CASE_ID, t(lang, "Fermer le cas", "Close the case"))
            .enabled(false)
            .build(handle)?;
    let close_case_discard_item = MenuItemBuilder::with_id(
        CLOSE_CASE_DISCARD_ID,
        t(lang, "Fermer sans enregistrer", "Close without saving"),
    )
    .enabled(false)
    .build(handle)?;
    let compact_case_item = MenuItemBuilder::with_id(
        COMPACT_CASE_ID,
        t(lang, "Compacter le cas", "Compact the case"),
    )
    .enabled(false)
    .build(handle)?;
    // Close Window already lives in the Window menu below -- not duplicated
    // here, to avoid two differently-labeled entries doing the same thing.
    #[allow(unused_mut)]
    let mut file_menu_builder =
        SubmenuBuilder::with_id(handle, FILE_SUBMENU_ID, t(lang, "Fichier", "File"))
            .text("menu-new-case", t(lang, "Nouveau cas", "New case"))
            // "Cas récents" isn't a submenu: it lives inside the "Ouvrir un
            // cas" modal instead (which already calls `list_recent_cases`),
            // avoiding the need to rebuild a native submenu at runtime for
            // something a modal already shows just as well.
            .text("menu-open-case", t(lang, "Ouvrir un cas", "Open a case"))
            .separator()
            .text(
                "menu-create-image",
                t(lang, "Créer une image disque", "Create a disk image"),
            )
            .separator()
            .item(&save_case_item)
            .item(&close_case_item)
            .item(&close_case_discard_item)
            .item(&compact_case_item)
            .separator()
            .text(
                "menu-open-journal",
                t(lang, "Consulter le journal", "View the journal"),
            )
            .separator()
            .text("menu-open-settings", t(lang, "Réglages", "Settings"));
    // macOS gets Quit for free in the "Forensics" app-menu below (platform
    // convention); Windows/Linux have no such menu, so it needs a home here.
    // A custom item, not `.quit()`: muda's GTK backend only wires up
    // Separator/Copy/Cut/Paste/SelectAll/About for predefined items — a
    // predefined Quit silently fails to appear at all on Linux (confirmed:
    // `is_item_supported!` in muda's gtk/mod.rs skips adding the menu entry
    // for anything else, including Quit, Undo, Redo, Minimize, Maximize,
    // CloseWindow). Windows does support predefined Quit, but a shared
    // custom item avoids yet another per-platform branch.
    #[cfg(not(target_os = "macos"))]
    {
        file_menu_builder = file_menu_builder
            .separator()
            .text("menu-quit", t(lang, "Quitter", "Quit"));
    }
    let file_menu = file_menu_builder.build()?;

    let edit_menu = SubmenuBuilder::new(handle, t(lang, "Édition", "Edit"))
        .undo()
        .redo()
        .separator()
        .cut()
        .copy()
        .paste()
        .select_all()
        .build()?;

    // An item that needs a case: disabled at construction, like Save/Close-case
    // above -- no case is open yet at startup, and `set_case_menu_enabled`
    // disables them again on every `close_case` too.
    let item = |id: &str, fr, en| {
        MenuItemBuilder::with_id(id, t(lang, fr, en))
            .enabled(false)
            .build(handle)
    };

    let source_menu =
        SubmenuBuilder::with_id(handle, SOURCE_SUBMENU_ID, t(lang, "Source", "Source"))
            .item(&item("menu-add-file", "Ajouter un fichier", "Add a file")?)
            .item(&item(
                "menu-add-folder",
                "Ajouter un dossier",
                "Add a folder",
            )?)
            .item(&item(
                "menu-add-image",
                "Ajouter une image disque",
                "Add a disk image",
            )?)
            .item(&item("menu-add-device", "Ajouter un disque", "Add a disk")?)
            .separator()
            .item(&item(
                "menu-recover-partitions",
                "Retrouver les partitions",
                "Recover partitions",
            )?)
            .item(&item(
                "menu-carving",
                "Récupérer des fichiers (carving)",
                "Recover files (carving)",
            )?)
            .separator()
            .item(&item(
                "menu-manage-hosts",
                "Gérer les hôtes",
                "Manage hosts",
            )?)
            .item(&item(
                "menu-manage-tags",
                "Gérer les marqueurs",
                "Manage tags",
            )?)
            .item(&item(
                "menu-manage-case-secrets",
                "Secrets du cas",
                "Case secrets",
            )?)
            .build()?;

    // "Traitements" by what they read or make. A new one goes into its category,
    // and the interface's texts that say where it is (`…NoneYet`) name it.
    let files_menu = SubmenuBuilder::new(handle, t(lang, "Contenu des fichiers", "File contents"))
        .item(&item(
            "menu-identify-file-types",
            "Identification des types de fichiers",
            "File type identification",
        )?)
        .item(&item(
            "menu-include-archives",
            "Inclure le contenu des archives",
            "Include archive contents",
        )?)
        .item(&item(
            "menu-include-embedded",
            "Inclure les fichiers incorporés",
            "Include embedded files",
        )?)
        .item(&item(
            "menu-generate-thumbnails",
            "Générer les miniatures",
            "Generate thumbnails",
        )?)
        .build()?;
    let hashes_menu = SubmenuBuilder::new(handle, t(lang, "Hashs et empreintes", "Hashes"))
        .item(&item(
            "menu-hash-files",
            "Calcul des hashs des fichiers",
            "File hashing",
        )?)
        .item(&item(
            "menu-compare-hashes",
            "Comparaison de hash",
            "Hash comparison",
        )?)
        .separator()
        .item(&item(
            "menu-perceptual-hash",
            "Empreintes perceptuelles",
            "Perceptual hashes",
        )?)
        .item(&item(
            "menu-compare-perceptual",
            "Comparaison d'empreintes perceptuelles",
            "Perceptual hash comparison",
        )?)
        .build()?;
    let systems_menu =
        SubmenuBuilder::new(handle, t(lang, "Artefacts système", "System artifacts"))
            .item(&item(
                "menu-windows-artifacts",
                "Artefacts Windows",
                "Windows artifacts",
            )?)
            .item(&item(
                "menu-macos-artifacts",
                "Artefacts macOS",
                "macOS artifacts",
            )?)
            .item(&item(
                "menu-linux-artifacts",
                "Artefacts Linux",
                "Linux artifacts",
            )?)
            .separator()
            .item(&item(
                "menu-ios-artifacts",
                "Artefacts iOS",
                "iOS artifacts",
            )?)
            .item(&item(
                "menu-android-artifacts",
                "Artefacts Android",
                "Android artifacts",
            )?)
            .separator()
            .item(&item(
                "menu-memory-artifacts",
                "Artefacts mémoire",
                "Memory artifacts",
            )?)
            .item(&item(
                "menu-dvr-artifacts",
                "Enregistreur vidéo",
                "Video recorder",
            )?)
            .build()?;
    let communications_menu = SubmenuBuilder::new(
        handle,
        t(lang, "Web et communications", "Web and communications"),
    )
    .item(&item(
        "menu-browser-artifacts",
        "Navigateurs web",
        "Web browsers",
    )?)
    .item(&item("menu-mail-artifacts", "Mail", "Mail")?)
    .item(&item("menu-messengers", "Messageries", "Messengers")?)
    .item(&item(
        "menu-phone",
        "Extractions mobiles",
        "Mobile extractions",
    )?)
    .build()?;
    let treatments_menu = SubmenuBuilder::with_id(
        handle,
        TREATMENTS_SUBMENU_ID,
        t(lang, "Traitements", "Treatments"),
    )
    .item(&files_menu)
    .item(&hashes_menu)
    .item(&systems_menu)
    .item(&communications_menu)
    .separator()
    .item(&item(
        "menu-extract-files",
        "Extraction des fichiers",
        "File extraction",
    )?)
    .build()?;

    let search_menu =
        SubmenuBuilder::with_id(handle, SEARCH_SUBMENU_ID, t(lang, "Recherche", "Search"))
            .item(&item(
                "menu-raw-search",
                "Recherche simple",
                "Simple search",
            )?)
            .item(&item(
                "menu-text-search",
                "Recherche avancée",
                "Advanced search",
            )?)
            // What the advanced search uses to read less.
            .separator()
            .item(&item(
                "menu-index-content",
                "Indexer le contenu",
                "Index content",
            )?)
            .build()?;

    let tools_menu = SubmenuBuilder::new(handle, t(lang, "Outils", "Tools"))
        .text(
            HASH_DATABASES_ID,
            t(lang, "Bases de hashs", "Hash databases"),
        )
        .text(
            PERCEPTUAL_DATABASES_ID,
            t(
                lang,
                "Bases d'empreintes perceptuelles",
                "Perceptual hash databases",
            ),
        )
        .build()?;

    // Same muda/GTK gap as Quit above (predefined Minimize/Maximize aren't
    // in the Linux backend's allowlist) -- custom items on every platform
    // rather than branching per OS, same call either way.
    let window_menu = SubmenuBuilder::new(handle, t(lang, "Fenêtre", "Window"))
        .text("menu-minimize", t(lang, "Réduire", "Minimize"))
        .text("menu-maximize", t(lang, "Zoom", "Maximize"))
        .build()?;

    // Custom item, not `.quit()`, on macOS too: confirmed live (2026-08-26)
    // that the native predefined Quit calls Cocoa's `terminate:` directly,
    // bypassing tao/Tauri's own event loop entirely -- `RunEvent::
    // ExitRequested` (what `lib.rs` hooks to save the open case on quit,
    // §6.3) never fires for it, though it fires fine for a window close or
    // this custom item's own `app.exit()` (Tauri's own doc comment on
    // `AppHandle::exit`: "Exits the app by triggering RunEvent::
    // ExitRequested and RunEvent::Exit"). Routes through the exact same
    // `"menu-quit" => app.exit(0)` arm `handle_event` below already has for
    // Windows/Linux (there for a different reason -- muda's GTK backend
    // doesn't wire up a predefined Quit at all), so no new handler needed.
    #[cfg(target_os = "macos")]
    let macos_quit_item =
        MenuItemBuilder::with_id("menu-quit", t(lang, "Quitter Forensics", "Quit Forensics"))
            .accelerator("CmdOrCtrl+Q")
            .build(handle)?;

    let about_item = MenuItemBuilder::with_id(
        ABOUT_ID,
        t(lang, "À propos de Forensics", "About Forensics"),
    )
    .build(handle)?;

    Menu::with_items(
        handle,
        &[
            #[cfg(target_os = "macos")]
            &SubmenuBuilder::new(handle, "Forensics")
                .item(&about_item)
                .separator()
                .services()
                .separator()
                .hide()
                .hide_others()
                .show_all()
                .separator()
                .item(&macos_quit_item)
                .build()?,
            &file_menu,
            &edit_menu,
            &source_menu,
            &treatments_menu,
            &search_menu,
            &tools_menu,
            &window_menu,
            #[cfg(not(target_os = "macos"))]
            &SubmenuBuilder::new(handle, t(lang, "Aide", "Help"))
                .item(&about_item)
                .build()?,
        ],
    )
}

/// Enables/disables every case-scoped menu item: "Enregistrer le
/// cas"/"Fermer le cas"/"Fermer sans enregistrer" (§6.5) in the File
/// submenu, and the whole "Source", "Traitements" and "Recherche" submenus -- all of these only make sense once a case is
/// actually open. Called from `case_commands.rs` right after `create_case`/
/// `open_case` succeed (`enabled: true`) and after `close_case` succeeds
/// (`enabled: false`), so the menu never offers an action the backend
/// would just reject with "no case is open" anyway (the frontend's own
/// `currentCase` check in `AppShell`'s `menu://action` handler stays as a
/// second guard, not the primary UX). A no-op if the app's menu or these
/// items can't be found (never expected, but menu lookups are fallible
/// rather than panicking).
pub fn set_case_menu_enabled<R: Runtime>(app: &AppHandle<R>, enabled: bool) {
    let Some(menu) = app.menu() else { return };
    let Some(file_menu) = menu
        .get(FILE_SUBMENU_ID)
        .and_then(|k| k.as_submenu().cloned())
    else {
        return;
    };
    for id in [
        SAVE_CASE_ID,
        CLOSE_CASE_ID,
        CLOSE_CASE_DISCARD_ID,
        COMPACT_CASE_ID,
    ] {
        if let Some(item) = file_menu.get(id).and_then(|k| k.as_menuitem().cloned()) {
            let _ = item.set_enabled(enabled);
        }
    }
    for id in [SOURCE_SUBMENU_ID, TREATMENTS_SUBMENU_ID, SEARCH_SUBMENU_ID] {
        if let Some(submenu) = menu.get(id).and_then(|k| k.as_submenu().cloned()) {
            set_items_enabled(&submenu, enabled);
        }
    }
}

/// Every item of `submenu`, and of the submenus in it. The submenus themselves
/// stay enabled: what they hold can be looked at without a case.
fn set_items_enabled<R: Runtime>(submenu: &Submenu<R>, enabled: bool) {
    for kind in submenu.items().unwrap_or_default() {
        match kind {
            MenuItemKind::MenuItem(item) => {
                let _ = item.set_enabled(enabled);
            }
            MenuItemKind::Submenu(submenu) => set_items_enabled(&submenu, enabled),
            _ => {}
        }
    }
}

pub fn handle_event<R: Runtime>(app: &AppHandle<R>, event: MenuEvent) {
    match event.id().0.as_str() {
        "menu-quit" => app.exit(0),
        "menu-minimize" => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.minimize();
            }
        }
        "menu-maximize" => {
            if let Some(window) = app.get_webview_window("main") {
                let _ = match window.is_maximized() {
                    Ok(true) => window.unmaximize(),
                    _ => window.maximize(),
                };
            }
        }
        // Everything else is a frontend-handled action -- one shared event
        // topic, the id itself as payload, rather than a `menu://<id>` topic
        // per item (each of which cost the frontend its own `listen()` IPC
        // round-trip to register).
        id => {
            let _ = app.emit("menu://action", id);
        }
    }
}

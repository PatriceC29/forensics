mod commands;
mod device_helper;
mod events;
mod journal;
mod menu;
mod state;

use commands::acquisition_commands::start_acquisition;
use commands::carving_commands::{list_carving_types, start_carving};
use commands::case_commands::{
    cancel_case_compaction, close_case, compact_case, create_case, delete_source,
    fetch_folder_subtree, force_unlock_case, get_case_room, get_case_versions, get_current_case,
    list_case_sources, list_recent_cases, open_case, record_device_subtree, record_lvm_children,
    record_partition_children, record_vm_snapshot_children, save_case,
};
use commands::device_commands::{list_devices, open_device, probe_copyable_devices};
use commands::file_tag_commands::{
    add_file_note, delete_file_note, list_file_marks, list_file_notes, list_file_tags,
    list_files_by_tag, list_noted_files, resolve_file_ref, tag_files, untag_files,
};
use commands::filesystem_commands::{
    get_dir_child_counts, get_filesystem_entry_metadata, get_filesystem_info,
    get_filter_vocabulary, get_fs_usage_period, list_filesystem_dir, list_filesystem_recursive,
    open_filesystem_file, open_filesystem_raw_streams, open_filesystem_slice,
    read_filesystem_dir_raw, scan_fs_usage_period, start_volume_inventory,
};
use commands::fulltext_commands::get_content_index_counts;
use commands::hash_commands::{compute_hash, list_source_hashes, verify_aff4_hashes};
use commands::hashdb_commands::{
    add_file_hashes_to_base, add_hash_entry, analyze_hash_csv, create_hash_database,
    delete_hash_databases, export_hash_databases, list_hash_databases, start_hash_import,
    update_hash_database,
};
use commands::hex_commands::read_window;
use commands::host_commands::{create_host, delete_host, list_hosts, merge_hosts, rename_host};
use commands::journal_commands::read_journal;
use commands::mail_commands::{
    decrypt_mail_logins, get_mail_column_values, get_mail_file_stats, get_mail_folders,
    get_mail_info, get_mail_message, get_mail_source, get_mail_tree, open_mail_attachment,
    query_mail_messages, save_mail_attachment, unlock_mail_pgp,
};
use commands::messenger_commands::{
    get_messenger_account, get_messenger_app_files, get_messenger_avatars, get_messenger_calls,
    get_messenger_chats, get_messenger_contact_chats, get_messenger_contacts, get_messenger_media,
    get_messenger_members, get_messenger_message, get_messenger_messages, get_messenger_pictures,
    get_messenger_summaries,
};
use commands::ocr_commands::get_ocr_status;
use commands::partition_commands::{
    get_partition_table, list_apfs_snapshots, read_apfs_container, read_lvm_pv, read_vss_catalog,
    start_partition_scan,
};
use commands::pgp_commands::{start_pgp_decryption, start_pgp_verification};
use commands::relocation_commands::{
    find_missing_sources, record_source_unavailable, relocate_source,
};
use commands::search_commands::{
    cancel_job, delete_raw_search, get_raw_search_hit, get_raw_search_hits, list_raw_searches,
    list_search_encodings, start_raw_search,
};
use commands::secrets_commands::{
    add_case_secret_bek_file, add_case_secret_keyfile, add_case_secret_password,
    add_case_secret_recovery_key, delete_case_certificate, delete_case_secret,
    export_case_secret_password_list, import_case_certificate, import_case_secret_password_list,
    list_case_certificates, list_case_secrets, try_image_password, try_volume_password,
};
use commands::settings_commands::{
    get_cpu_count, get_settings, list_hash_algorithms, save_settings,
};
use commands::source_commands::{
    add_folder, close_source, find_folder_overlaps, get_source_info, graykey_extractions,
    list_vm_snapshots, move_source_to_host, open_apfs_snapshot, open_apfs_volume, open_file,
    open_host_source, open_image, open_ios_backup, open_lv, open_partition, open_vm_snapshot,
    open_vss_snapshot, set_source_timezone, ufed_extractions,
};
use commands::status_commands::{get_case_status, get_memory_usage};
use commands::tag_commands::{
    add_source_note, create_tag, delete_source_note, delete_tag, list_all_source_tags,
    list_source_notes, list_tags, rename_tag, set_tag_color, tag_source, untag_source,
};
use commands::thumbnail_commands::get_thumbnails;
use commands::timeline_commands::{
    delete_timeline_view, get_timeline_bounds, get_timeline_chart, get_timeline_counts,
    get_timeline_dates, get_timeline_odd, get_timeline_odd_counts, get_timeline_page,
    get_timeline_position, get_timeline_state, list_timeline_views, prepare_timeline_filter,
    save_timeline_view, start_timeline,
};
use commands::treatment_commands::{
    case_digest_algorithms, case_perceptual_algorithms, get_treatment_done_counts,
    list_treatable_sources, reset_source, start_android_artifacts, start_archive_inclusion,
    start_browser_artifacts, start_content_indexing, start_dvr_artifacts, start_embedded_inclusion,
    start_extraction, start_file_hashing, start_hash_comparison, start_ios_artifacts,
    start_linux_artifacts, start_macos_artifacts, start_mail_artifacts, start_memory_artifacts,
    start_messengers, start_perceptual_comparison, start_perceptual_hashing, start_phone,
    start_text_search, start_thumbnails, start_type_identification, start_windows_artifacts,
};
use commands::ui_state_commands::{get_sources_tree_state, set_sources_tree_state};
use commands::windows_artifact_commands::{
    find_artifact_recording, get_battery_chart, get_browser_artifact_counts, get_clock_doubts,
    get_source_artifact_counts, get_windows_artifact_catalog, get_windows_artifact_counts,
    get_windows_artifact_values, list_artifact_previews, open_artifact_preview,
    query_windows_artifacts,
};
use state::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::new();
    app_state.watch_case_accesses();
    journal::set_global_state(app_state.clone());
    journal::install_panic_hook();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        // Built with the default language here -- `app.path()` (which
        // `get_settings` needs) isn't usable yet this early in the builder
        // chain (its backing state isn't `manage()`d until later), confirmed
        // by a real panic ("state() called before manage() for ...
        // PathResolver") when this was attempted directly. Corrected for a
        // non-default persisted language inside `.setup()` below instead,
        // where `app.path()` already works (see the log-dir call right
        // after) — the same `set_menu` swap `save_settings` uses later.
        .menu(|handle| menu::build(handle, "fr"))
        .on_menu_event(menu::handle_event)
        .setup(|app| {
            let log_dir = app.path().app_log_dir()?;
            let guard = forensics_core::log::init_file_logging(&log_dir)
                .expect("failed to initialize journal file logging");
            app.manage(guard);

            let settings = get_settings(app.handle().clone()).unwrap_or_default();
            if settings.language != "fr" {
                app.set_menu(menu::build(app.handle(), &settings.language)?)?;
            }
            commands::settings_commands::apply_image_cache_setting(&settings);
            commands::media_commands::configure(app.handle());

            // The taskbar's icon, set on the window itself: left to the
            // executable's resources it turned generic whenever Windows
            // couldn't read them (an exe run from a network share, a stale
            // icon cache).
            #[cfg(windows)]
            if let (Some(window), Some(icon)) = (
                app.get_webview_window("main"),
                app.default_window_icon().cloned(),
            ) {
                let _ = window.set_icon(icon);
            }

            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            open_file,
            open_image,
            open_host_source,
            open_ios_backup,
            graykey_extractions,
            ufed_extractions,
            commands::media_commands::media_player_open,
            commands::media_commands::media_player_next,
            commands::media_commands::media_player_close,
            commands::list_export_commands::copy_list_to_clipboard,
            commands::list_export_commands::begin_export_list,
            commands::list_export_commands::append_export_list,
            commands::list_export_commands::finish_export_list,
            commands::list_export_commands::open_exported_list,
            commands::volume_file_commands::detect_volume_file,
            commands::volume_file_commands::add_volume_file,
            commands::volume_file_commands::open_volume_file,
            open_partition,
            open_vss_snapshot,
            open_lv,
            open_vm_snapshot,
            list_vm_snapshots,
            open_apfs_volume,
            open_apfs_snapshot,
            get_source_info,
            set_source_timezone,
            close_source,
            read_window,
            compute_hash,
            verify_aff4_hashes,
            list_source_hashes,
            start_raw_search,
            list_raw_searches,
            get_raw_search_hits,
            get_raw_search_hit,
            delete_raw_search,
            list_search_encodings,
            cancel_job,
            list_devices,
            open_device,
            probe_copyable_devices,
            get_partition_table,
            start_partition_scan,
            start_carving,
            list_carving_types,
            read_apfs_container,
            list_apfs_snapshots,
            read_vss_catalog,
            read_lvm_pv,
            get_filesystem_info,
            list_filesystem_dir,
            list_filesystem_recursive,
            commands::viewer_commands::view_file,
            commands::viewer_commands::preview_memory_media,
            commands::registry_commands::registry_list,
            commands::registry_commands::registry_value,
            commands::registry_commands::registry_find,
            get_dir_child_counts,
            get_filter_vocabulary,
            get_filesystem_entry_metadata,
            read_filesystem_dir_raw,
            open_filesystem_file,
            open_filesystem_slice,
            open_filesystem_raw_streams,
            scan_fs_usage_period,
            get_fs_usage_period,
            start_volume_inventory,
            read_journal,
            get_settings,
            save_settings,
            get_cpu_count,
            list_hash_algorithms,
            start_type_identification,
            start_file_hashing,
            start_extraction,
            start_archive_inclusion,
            start_embedded_inclusion,
            start_thumbnails,
            start_perceptual_hashing,
            start_windows_artifacts,
            start_browser_artifacts,
            start_macos_artifacts,
            start_mail_artifacts,
            start_messengers,
            start_ios_artifacts,
            start_android_artifacts,
            start_linux_artifacts,
            start_dvr_artifacts,
            start_memory_artifacts,
            start_phone,
            start_content_indexing,
            start_text_search,
            commands::text_search_commands::list_text_searches,
            commands::text_search_commands::get_text_search_hits,
            commands::text_search_commands::get_text_search_hit,
            commands::text_search_commands::get_text_search_matches,
            commands::text_search_commands::get_text_search_more_matches,
            commands::text_search_commands::delete_text_search,
            get_content_index_counts,
            get_timeline_bounds,
            get_timeline_chart,
            get_timeline_counts,
            get_timeline_page,
            get_timeline_dates,
            get_timeline_odd,
            get_timeline_odd_counts,
            list_timeline_views,
            save_timeline_view,
            delete_timeline_view,
            get_timeline_position,
            get_timeline_state,
            prepare_timeline_filter,
            start_timeline,
            get_case_status,
            get_memory_usage,
            get_ocr_status,
            get_thumbnails,
            get_mail_tree,
            get_messenger_chats,
            get_messenger_messages,
            get_messenger_members,
            get_messenger_contacts,
            get_messenger_contact_chats,
            get_messenger_media,
            get_messenger_calls,
            get_messenger_account,
            get_messenger_message,
            get_messenger_app_files,
            get_messenger_summaries,
            get_messenger_pictures,
            get_messenger_avatars,
            get_mail_folders,
            get_mail_info,
            decrypt_mail_logins,
            get_mail_file_stats,
            query_mail_messages,
            get_mail_column_values,
            get_mail_message,
            get_mail_source,
            unlock_mail_pgp,
            start_pgp_decryption,
            start_pgp_verification,
            open_mail_attachment,
            save_mail_attachment,
            get_windows_artifact_catalog,
            get_windows_artifact_counts,
            find_artifact_recording,
            list_artifact_previews,
            open_artifact_preview,
            get_browser_artifact_counts,
            get_battery_chart,
            get_clock_doubts,
            get_source_artifact_counts,
            query_windows_artifacts,
            get_windows_artifact_values,
            reset_source,
            start_hash_comparison,
            start_perceptual_comparison,
            case_digest_algorithms,
            case_perceptual_algorithms,
            list_hash_databases,
            create_hash_database,
            update_hash_database,
            delete_hash_databases,
            analyze_hash_csv,
            start_hash_import,
            add_hash_entry,
            add_file_hashes_to_base,
            export_hash_databases,
            list_treatable_sources,
            get_treatment_done_counts,
            create_case,
            open_case,
            get_case_versions,
            get_case_room,
            compact_case,
            cancel_case_compaction,
            force_unlock_case,
            save_case,
            close_case,
            get_current_case,
            list_recent_cases,
            list_case_sources,
            record_device_subtree,
            record_partition_children,
            record_lvm_children,
            record_vm_snapshot_children,
            add_folder,
            find_folder_overlaps,
            fetch_folder_subtree,
            start_acquisition,
            delete_source,
            list_hosts,
            create_host,
            delete_host,
            find_missing_sources,
            relocate_source,
            record_source_unavailable,
            merge_hosts,
            rename_host,
            move_source_to_host,
            list_tags,
            list_all_source_tags,
            create_tag,
            rename_tag,
            set_tag_color,
            delete_tag,
            tag_source,
            untag_source,
            list_source_notes,
            add_source_note,
            delete_source_note,
            list_case_secrets,
            list_case_certificates,
            import_case_certificate,
            delete_case_certificate,
            add_case_secret_password,
            try_volume_password,
            try_image_password,
            add_case_secret_recovery_key,
            add_case_secret_bek_file,
            add_case_secret_keyfile,
            import_case_secret_password_list,
            export_case_secret_password_list,
            delete_case_secret,
            resolve_file_ref,
            tag_files,
            untag_files,
            list_file_tags,
            list_file_notes,
            add_file_note,
            delete_file_note,
            list_files_by_tag,
            commands::item_tag_commands::tag_artifacts,
            commands::item_tag_commands::untag_artifacts,
            commands::item_tag_commands::tag_mail_messages,
            commands::item_tag_commands::untag_mail_messages,
            commands::item_tag_commands::list_matching_artifact_ids,
            commands::item_tag_commands::list_matching_mail_ids,
            commands::item_tag_commands::list_artifact_tags,
            commands::item_tag_commands::tag_messenger_messages,
            commands::item_tag_commands::untag_messenger_messages,
            commands::item_tag_commands::list_messenger_message_tags,
            commands::item_tag_commands::find_messenger_message_position,
            commands::item_tag_commands::list_mail_message_tags,
            commands::item_tag_commands::tag_search_hits,
            commands::item_tag_commands::untag_search_hits,
            commands::item_tag_commands::list_search_hit_tags,
            commands::item_tag_commands::find_search_hit_position,
            commands::item_tag_commands::list_tagged_items,
            commands::item_tag_commands::find_windows_artifact_position,
            commands::item_tag_commands::find_mail_message_position,
            commands::item_tag_commands::get_windows_artifact_row,
            commands::item_tag_commands::get_mail_message_row,
            list_noted_files,
            list_file_marks,
            get_sources_tree_state,
            set_sources_tree_state,
        ])
        .build(tauri::generate_context!())
        .expect("error while running tauri application")
        .run(|app_handle, event| {
            // §6.3: a case saves automatically on close *or* on quitting the
            // app itself -- "Fermer sans enregistrer" is the one deliberate
            // exception, an explicit action distinct from just quitting.
            // `ExitRequested` covers both the last window closing and a
            // full app quit (Cmd+Q, ...), so one hook handles both. Best
            // effort, single attempt: blocking quit indefinitely to retry a
            // save would be a worse outcome than occasionally losing the
            // last few seconds of unsaved edits, and `Case::save` failing
            // here (SQLITE_BUSY/LOCKED) is rare in practice.
            if let tauri::RunEvent::ExitRequested { .. } = event {
                let state = app_handle.state::<AppState>();
                // Outer `Err` just means no case was open (the common
                // case) -- nothing to save, not a failure worth logging.
                if let Ok(Err(e)) = state.save_case() {
                    forensics_core::log::journal::error("save_on_exit", &e.to_string());
                }
            }
        });
}

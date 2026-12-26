//! DDL for a case's SQLite file (cahier des charges §6.3). See `case/mod.rs`
//! module doc for the rationale behind each table group; this file is just
//! the DDL itself plus the version-check gate.
//!
//! `PRAGMA user_version` has to be bumped on *any* change to the DDL —
//! even a nominally additive one, like a new nullable column — because the
//! hand-written `SELECT`s elsewhere in `case::*` name an exact column list
//! and would otherwise fail on a file written by an older version — with a
//! matching step in [`check_version_and_migrate`]'s chain. `Case::open`
//! refuses both a file newer than [`SCHEMA_VERSION`] (can't understand it)
//! and one older than the first supported step rather than guessing —
//! silently misinterpreting an evidence file is worse than refusing to
//! open it.

use rusqlite::Connection;

use super::CaseError;

pub const SCHEMA_VERSION: i64 = 71;

/// The last version whose main file still held `journal_entry` directly
/// (before `[JOURNAL_SCHEMA_SQL]` moved it to its own file — see
/// `Case`'s module doc for why sharing one file with `conn` made journal
/// writes silently fail for the rest of a session once `conn` held the
/// writer lock). `migrate_journal_to_its_own_file` is the one-step upgrade
/// from this version; nothing older than it has a migration path.
const PRE_JOURNAL_SPLIT_VERSION: i64 = 3;

/// The version just before `source_tag`/`source_note` were added (§6.1,
/// §6.5 — tags and notes on case sources). `migrate_add_source_tags` is
/// the one-step upgrade from it; migrations chain, so a v3 file runs the
/// journal split first and then this.
const PRE_SOURCE_TAGS_VERSION: i64 = 4;

/// The version just before `ui_state` was added (left panel navigation
/// restored on reopen — sources-tree expand state and the central file
/// browser's last position). `migrate_add_ui_state` is the one-step
/// upgrade from it.
const PRE_UI_STATE_VERSION: i64 = 5;

/// The version just before `file_ref` became the case's full file table
/// (identity = entry address within the volume, see `case::file_refs`)
/// and `volume_inventory` was added. `migrate_to_file_table` is the
/// one-step upgrade from it.
const PRE_FILE_TABLE_VERSION: i64 = 6;

/// The version just before `source.created_on`/`modified_on`/`accessed_on`
/// were added (§5.1 — a folder/file added via "Ajouter un dossier…" carries
/// its own host filesystem timestamps, captured once at walk time, the same
/// way `size_bytes` already is for a file). `migrate_add_source_dates` is
/// the one-step upgrade from it.
const PRE_SOURCE_DATES_VERSION: i64 = 7;

/// The version just before `case_secret` was added (§17 — a case-wide
/// secrets trousseau: passwords, BitLocker recovery keys, extracted BEK
/// key bytes today; archive passwords, LUKS passphrases and EFS
/// certificates are meant to reuse the same table later rather than each
/// growing their own, see `case::secrets`). `migrate_add_case_secrets` is
/// the one-step upgrade from it.
const PRE_CASE_SECRETS_VERSION: i64 = 8;

/// The version just before `case_secret` was renamed from its original
/// name, `bitlocker_secret` (from when this trousseau was still
/// BitLocker-only) -- caught live (2026-09-23) reopening a case that had
/// already run `migrate_add_case_secrets` under its old name before the
/// rename, which left it stuck at [`SCHEMA_VERSION`] with a table this
/// crate's own queries no longer knew the name of. `migrate_rename_to_case_secret`
/// is the one-step upgrade from it, and handles a fresh case that only
/// ever had `case_secret` (nothing to rename) the same as one still
/// carrying `bitlocker_secret`.
const PRE_CASE_SECRET_RENAME_VERSION: i64 = 9;

/// The version just before `source_hash` (persisted per-source hashes, see
/// `case::source_hashes`). `migrate_add_source_hashes` is the one-step
/// upgrade from it.
const PRE_SOURCE_HASH_VERSION: i64 = 10;

/// The version just before the tag palette's orange and amber were
/// replaced by their brighter variants: `migrate_recolor_warm_tags` moves
/// tags still carrying the two old values onto the new ones.
const PRE_TAG_RECOLOR_VERSION: i64 = 11;

/// The version just before `volume_usage_period` (a volume's usage window,
/// see `case::usage_periods`). `migrate_add_usage_periods` is the one-step
/// upgrade from it.
const PRE_USAGE_PERIOD_VERSION: i64 = 12;
const PRE_FILE_TYPE_VERSION: i64 = 13;
const PRE_FILE_TYPE_INDEX_VERSION: i64 = 14;
/// Before the `source` lookup indexes (`migrate_add_source_indexes`).
const PRE_SOURCE_INDEX_VERSION: i64 = 15;
/// Before per-file digests (`file_hash`, `case::file_hashes`).
const PRE_FILE_HASH_VERSION: i64 = 16;
/// Before the record of which secret unlocked an encrypted source
/// (`source_unlock`, `case::source_unlocks`).
const PRE_SOURCE_UNLOCK_VERSION: i64 = 17;
/// Before the hash-database matches (`file_hash_match`, `case::hash_matches`).
const PRE_HASH_MATCH_VERSION: i64 = 18;
/// Before a file-table row kept its entry's attributes (`file_ref.attributes`,
/// for the recursive view's attributes column and filter).
const PRE_FILE_ATTRIBUTES_VERSION: i64 = 19;
/// Before it kept its dates' own basis (`file_ref.time_basis`: an archive
/// entry's local time). This step marks every inventory unfinished, so each
/// volume is inventoried again (attributes and basis) on its next display.
const PRE_FILE_TIME_BASIS_VERSION: i64 = 20;
/// Before the thumbnails' origins (`thumbnail_origin`, `case::thumbnail_origins`).
const PRE_THUMBNAIL_ORIGIN_VERSION: i64 = 21;
/// Before the Windows artefacts (`windows_artifact`, `case::windows_artifacts`).
const PRE_WINDOWS_ARTIFACT_VERSION: i64 = 22;
/// Before the Windows artefacts' per-kind index: a table of one kind (an
/// event log's hundreds of thousands of rows) was read through a scan of
/// every kind's rows.
const PRE_WINDOWS_ARTIFACT_INDEX_VERSION: i64 = 23;
/// Before the Mail artefacts (`mail_*`, `case::mail`).
const PRE_MAIL_VERSION: i64 = 24;
/// Before the treatable-files index: the files a treatment would visit were
/// counted by a scan of the whole file table every time the treatment
/// window opened (seconds, on a volume of 1.6 million files).
const PRE_TREATABLE_INDEX_VERSION: i64 = 25;

/// The rows a treatment visits (`file_refs::TREATABLE`), by source: a
/// partial index holding nothing else, so counting them reads the index
/// alone and never the (wide) rows.
const TREATABLE_INDEX_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_file_ref_treatable ON file_ref(source_id)
  WHERE is_dir = 0 AND is_virtual = 0 AND deleted_on IS NULL AND address IS NOT NULL;
";

/// Before the mail threads' index: counting a discussion's messages (one count
/// per row of the window the list shows) scanned every message of the case
/// each time -- 25 ms a row on 39 000 messages, 5 s a window.
const PRE_MAIL_THREAD_INDEX_VERSION: i64 = 26;

/// The live messages of a discussion, by discussion.
const MAIL_THREAD_INDEX_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_mail_message_thread ON mail_message(thread_id)
  WHERE deleted_on IS NULL;
";

/// Before the tags on derived rows: only files, sources and hits could carry one.
const PRE_ITEM_TAGS_VERSION: i64 = 27;

/// Tags on the rows a treatment derives -- a Windows artefact, a mail
/// message -- which a new run replaces under new ids. A mark therefore holds
/// what *identifies* the row (an artefact: its kind, origin file, locator,
/// time and title; a message: its mailbox file and offset), never its id,
/// and the row is found again by that after a run. `0` / `''` stand for
/// "none" so the key can be a primary key.
const ITEM_TAG_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS artifact_tag (
  tag_id         INTEGER NOT NULL REFERENCES tag(id),
  source_id      INTEGER NOT NULL REFERENCES source(id),
  kind           TEXT NOT NULL,
  origin_file_id INTEGER NOT NULL DEFAULT 0,
  origin_locator TEXT NOT NULL DEFAULT '',
  occurred       TEXT NOT NULL DEFAULT '',
  title          TEXT NOT NULL DEFAULT '',
  tagged_on      TEXT NOT NULL,
  deleted_on     TEXT,
  PRIMARY KEY (tag_id, source_id, kind, origin_file_id, origin_locator, occurred, title)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mail_tag (
  tag_id     INTEGER NOT NULL REFERENCES tag(id),
  source_id  INTEGER NOT NULL REFERENCES source(id),
  file_id    INTEGER NOT NULL,
  offset     INTEGER NOT NULL,
  tagged_on  TEXT NOT NULL,
  deleted_on TEXT,
  PRIMARY KEY (tag_id, file_id, offset)
) WITHOUT ROWID;
";

/// Before the indexes on the marks: finding the tags of a page of rows
/// scanned the whole mark table for each row (6 s a page of 500 messages
/// with 50 000 marked), and listing what a tag marks searched the file's
/// messages for each mark (4.4 min for those 50 000).
const PRE_ITEM_TAG_INDEX_VERSION: i64 = 28;

/// The marks, by what identifies the row they are on (the join of
/// `item_tags::ARTIFACT_MATCH` and of the message lookup), and the rows by
/// what a mark holds (the other way round: listing what a tag marks).
const ITEM_TAG_INDEX_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_mail_tag_message ON mail_tag(file_id, offset)
  WHERE deleted_on IS NULL;
CREATE INDEX IF NOT EXISTS idx_mail_message_position ON mail_message(file_id, offset)
  WHERE deleted_on IS NULL;
CREATE INDEX IF NOT EXISTS idx_windows_artifact_origin
  ON windows_artifact(source_id, kind, COALESCE(origin_file_id, 0)) WHERE deleted_on IS NULL;
CREATE INDEX IF NOT EXISTS idx_artifact_tag_row
  ON artifact_tag(source_id, kind, origin_file_id, origin_locator) WHERE deleted_on IS NULL;
";

/// Before the mail summary indexes: the filters' values and a message's
/// position in the list read every message with two joins each (24 and
/// 32 ms for 39 000 messages, seconds for a million).
const PRE_MAIL_SUMMARY_INDEX_VERSION: i64 = 29;

/// Covering indexes of the two questions: how many messages have each
/// combination of flags, state and OpenPGP kind in a folder (the filters'
/// values), and how many come before a date in a folder (the position in the
/// plain list). Counted from the index alone.
const MAIL_SUMMARY_INDEX_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_mail_message_summary
  ON mail_message(folder_id, flags, deleted, pgp) WHERE deleted_on IS NULL;
CREATE INDEX IF NOT EXISTS idx_mail_message_order
  ON mail_message(folder_id, date, id) WHERE deleted_on IS NULL;
";

const PRE_FULLTEXT_VERSION: i64 = 30;

/// Raw searches ("Recherche simple") and their hits, kept until the user
/// deletes the search: each hit with its bytes around it (shown without
/// reading the evidence again), the volume and the file it lies in when they
/// were found, and where in the file (`place`: its content, its slack, its
/// record of the volume's table, a volume but no file, no volume at all).
const PRE_RAW_SEARCH_VERSION: i64 = 32;

/// Advanced searches ("Recherche avancée"): each term of a search, the items
/// (a file, a mail message, an artefact -- by the identity the index and the
/// tags use, never an id a new run would change) it was found in with how
/// many times, and each match with the text around it. Kept until the user
/// deletes the search; purged with a source reset.
const PRE_TEXT_SEARCH_VERSION: i64 = 33;
const TEXT_SEARCH_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS text_search (
  id          INTEGER PRIMARY KEY,
  terms       TEXT NOT NULL,
  kinds       TEXT NOT NULL,
  sources     TEXT NOT NULL DEFAULT '',
  used_index  INTEGER NOT NULL DEFAULT 0,
  state       TEXT NOT NULL DEFAULT 'running'
              CHECK (state IN ('running', 'done', 'cancelled', 'failed')),
  note        TEXT,
  created_on  TEXT NOT NULL,
  deleted_on  TEXT
);
CREATE TABLE IF NOT EXISTS text_search_term (
  id         INTEGER PRIMARY KEY,
  search_id  INTEGER NOT NULL REFERENCES text_search(id),
  position   INTEGER NOT NULL,
  term       TEXT NOT NULL,
  items      INTEGER NOT NULL DEFAULT 0,
  matches    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS text_search_hit (
  id         INTEGER PRIMARY KEY,
  term_id    INTEGER NOT NULL REFERENCES text_search_term(id),
  kind       TEXT NOT NULL CHECK (kind IN ('file', 'mail', 'artifact', 'messenger')),
  source_id  INTEGER NOT NULL REFERENCES source(id),
  file_id    INTEGER NOT NULL DEFAULT 0,
  ref        TEXT NOT NULL DEFAULT '',
  title      TEXT NOT NULL DEFAULT '',
  matches    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_text_search_hit ON text_search_hit(term_id, id);
CREATE TABLE IF NOT EXISTS text_search_match (
  hit_id    INTEGER NOT NULL REFERENCES text_search_hit(id),
  position  INTEGER NOT NULL,
  before    TEXT NOT NULL,
  matched   TEXT NOT NULL,
  after     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_text_search_match ON text_search_match(hit_id, position);
";
/// Tags on search results: a raw search's hit, an advanced search's item
/// (`kind` says which table `hit_id` is in). A search is never run again in
/// place -- a new run is a new search -- so its results keep their ids for
/// as long as it exists, and the mark holds the id. Marks whose result is
/// gone (a source reset) are purged with it, an id being reusable.
const PRE_SEARCH_TAG_VERSION: i64 = 34;
const SEARCH_TAG_TABLE_SQL: &str = "
CREATE TABLE IF NOT EXISTS search_tag (
  tag_id     INTEGER NOT NULL REFERENCES tag(id),
  kind       TEXT NOT NULL CHECK (kind IN ('raw', 'text')),
  hit_id     INTEGER NOT NULL,
  tagged_on  TEXT NOT NULL,
  deleted_on TEXT,
  PRIMARY KEY (tag_id, kind, hit_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_search_tag_hit ON search_tag(kind, hit_id)
  WHERE deleted_on IS NULL;
";
/// Before the index of a term's items in the order they are shown (the
/// most matches first): each page, each landing and each filtered list
/// sorted all of a term's items again.
const PRE_TEXT_SEARCH_ORDER_VERSION: i64 = 35;
const TEXT_SEARCH_ORDER_SQL: &str = "
DROP INDEX IF EXISTS idx_text_search_hit;
CREATE INDEX IF NOT EXISTS idx_text_search_hit_order
  ON text_search_hit(term_id, matches DESC, id);
";
/// Before a raw search's hit said it was read through a volume's decrypted
/// view (a BitLocker volume whose source is its encrypted bytes: an image or
/// a disk wholly encrypted) -- its offset is one of that view, which its hex
/// view must then read.
const PRE_RAW_HIT_DECRYPTED_VERSION: i64 = 36;

/// Before the record of what each indexing run covered. A run records, per
/// source and kind (`file`, `mail`, `artifact`), the newest row of that kind
/// it saw (`through`): the index is up to date while no newer row exists --
/// the files it read and found no text in leave no document, so the
/// documents alone can't tell.
const PRE_FULLTEXT_RUN_VERSION: i64 = 37;
/// Before `mail_message.subject_clear`: the subject of an encrypted OpenPGP
/// message once decrypted (Thunderbird writes `...` in the envelope and keeps
/// the real one inside), what the list shows when the Mail treatment could
/// open the message. The subject as stored stays in `subject`.
const PRE_SUBJECT_CLEAR_VERSION: i64 = 38;
/// Before `file_thumbnail`: the miniatures of the browser's thumbnail view,
/// one JPEG per file (`state` `ok`), or the fact that the file has none to
/// give (`none`: not a picture, a document, a video without a frame) or could
/// not be rendered (`failed`: damaged). A cache of renderings, not
/// evidence-derived history: a rerun replaces the row.
const PRE_FILE_THUMBNAIL_VERSION: i64 = 39;
const FILE_THUMBNAIL_SQL: &str = "
CREATE TABLE IF NOT EXISTS file_thumbnail (
  file_id     INTEGER PRIMARY KEY REFERENCES file_ref(id),
  state       TEXT NOT NULL CHECK (state IN ('ok', 'none', 'failed')),
  width       INTEGER NOT NULL DEFAULT 0,
  height      INTEGER NOT NULL DEFAULT 0,
  data        BLOB,
  computed_on TEXT NOT NULL
);
";
/// Before the perceptual hashes: `file_perceptual` holds one hash per file,
/// algorithm and frame (a recording's pictures) -- the variants of each
/// orientation end to end -- `file_perceptual_state` what a run made of each
/// file (so a rerun with the same settings skips it) and the settings it ran
/// with. A perceptual comparison writes its matches in `file_hash_match`, with
/// the `distance` (bits that differ) and the `orientation` that matched; an
/// exact match has neither. Derived results: a run supersedes the previous
/// ones by soft deletion.
const PRE_PERCEPTUAL_VERSION: i64 = 40;
/// Before the file-kind index: the status bar's count of files and the newest
/// row of each source (`fulltext::heads`, is the content index stale?) read
/// the whole file table -- 11 s cold, 1.5 s warm, every 20 s, on a case of
/// 4.5 million rows, holding the case all the while.
const PRE_FILE_KIND_INDEX_VERSION: i64 = 41;
/// Before the messengers (`messenger_*`, `case::messenger`): the conversations
/// of WhatsApp, Signal... read from the applications' own stores. A source's
/// accounts, their conversations (`key`: the application's identifier of it),
/// the people of each, and every message with what it carries; derived
/// results, soft-deleted and replaced by each run.
const PRE_MESSENGER_VERSION: i64 = 42;
/// Before the messengers' contacts (`messenger_contact`: the people an
/// application knows, whatever conversation they are in) and the file of a
/// message's miniature (`att_thumb_file_id`, to draw what is no longer there).
const PRE_MESSENGER_CONTACTS_VERSION: i64 = 43;
/// Before what a store says about its account (`messenger_account.details`: the
/// owner's identifiers, profile picture, devices -- a JSON list of facts).
const PRE_MESSENGER_ACCOUNT_DETAILS_VERSION: i64 = 44;
/// Before the marks on messenger messages (`messenger_tag`): a tag marks a
/// message by what holds it across runs -- the account's store file and the
/// message's row in that store -- never by its id (a run writes it again under
/// a new one), like `mail_tag`'s `(file, offset)`.
const PRE_MESSENGER_TAG_VERSION: i64 = 45;
/// Before the instant messages in the content index: the three tables that
/// name a kind of document (`fulltext_doc`, `fulltext_run`, `text_search_hit`)
/// accept `messenger` beside file, mail and artefact. A `CHECK` can't be
/// altered, so they are rebuilt, rows kept (`widen_document_kinds`).
const PRE_FULLTEXT_MESSENGER_VERSION: i64 = 46;
/// Before the key of an attachment the application keeps encrypted
/// (`messenger_message.att_key`: Signal Desktop's `localKey`), which opens it
/// as the container of its plain file.
const PRE_MESSENGER_ATTACHMENT_KEY_VERSION: i64 = 47;
/// Before the quote a reply holds and the reactions to a message
/// (`messenger_message.quote`, `.reactions`).
const PRE_MESSENGER_REPLIES_VERSION: i64 = 48;
/// Before the earlier versions of an edited message
/// (`messenger_message.edits`).
const PRE_MESSENGER_EDITS_VERSION: i64 = 49;
/// Before the delivery states of a message (`messenger_message.receipts`).
const PRE_MESSENGER_RECEIPTS_VERSION: i64 = 50;
/// Before the forwarding score of a message (`messenger_message.forwarded`).
const PRE_MESSENGER_FORWARDED_VERSION: i64 = 51;
/// Before the profile pictures (`messenger_picture`).
const PRE_MESSENGER_PICTURE_VERSION: i64 = 52;
/// Before the miniature a message's store keeps in its own database
/// (`messenger_message.att_thumb_data`).
const PRE_MESSENGER_THUMB_DATA_VERSION: i64 = 53;
/// Before the files carving found (`carved_source`, `carved_file`).
const PRE_CARVING_VERSION: i64 = 54;
/// Before the volume's bucket of orphans was named `[orphans]` (it was
/// `$OrphanFiles`, like Sleuth Kit's): the paths of the case's files are
/// rewritten to the new name (`ORPHANS_RENAME_SQL`).
const PRE_ORPHANS_RENAME_VERSION: i64 = 55;
/// Before the content index kept the files it read and found no text in
/// (`fulltext_no_text`): a search read each of them again, and so did a new
/// indexing run -- 50 678 files, 31 GB, on a case of 680 000.
const PRE_FULLTEXT_NO_TEXT_VERSION: i64 = 56;
/// Before a file marked with no text said whether OCR was on (`ocr`): one marked by a run without OCR
/// (a scanned PDF) is read again by a run with it.
const PRE_FULLTEXT_NO_TEXT_OCR_VERSION: i64 = 57;
/// Before a messenger's contact had the time the application last saw them online (`last_seen`).
const PRE_CONTACT_LAST_SEEN_VERSION: i64 = 58;
const PRE_UNREACHABLE_PATHS_VERSION: i64 = 59;
/// Before a secret could be a LUKS key file (`case_secret.kind` `'keyfile'`).
const PRE_KEYFILE_SECRET_VERSION: i64 = 60;
/// Before a document could share the words of another
/// (`fulltext_doc.words_of`: a file identical to one already indexed).
const PRE_SAME_CONTENT_VERSION: i64 = 61;
/// The documents that share another's words, found by it
/// (`fulltext::add_same`, and the hand-over when that one goes).
const FULLTEXT_WORDS_OF_INDEX_SQL: &str = "CREATE INDEX IF NOT EXISTS idx_fulltext_doc_words
  ON fulltext_doc(words_of) WHERE words_of IS NOT NULL;";

/// Before the content index's words left SQLite's FTS5 for Tantivy
/// (`fulltext::words`, a folder beside the case).
const PRE_TANTIVY_VERSION: i64 = 62;
/// The documents removed, whose words go when the case is saved
/// (`fulltext::commit_with_case`): written by the trigger whatever removes
/// them (a re-run, a reset), in the case's own transaction.
const FULLTEXT_GONE_SQL: &str = "
CREATE TABLE IF NOT EXISTS fulltext_gone (id INTEGER PRIMARY KEY);
CREATE TRIGGER IF NOT EXISTS fulltext_doc_gone AFTER DELETE ON fulltext_doc
  WHEN OLD.words_of IS NULL
  BEGIN INSERT OR IGNORE INTO fulltext_gone (id) VALUES (OLD.id); END;
";

/// Before the artefacts' counts were kept as they change (`artifact_count`).
const PRE_ARTIFACT_COUNT_VERSION: i64 = 63;
/// The live artefact rows per source and kind, those with a date, and a
/// count of the changes: what the tree, a table's header and its cached
/// order read, where counting the rows took two minutes for one kind of 138
/// million (an iPhone's FSEvents). Kept by triggers, whatever writes the
/// rows; no statement changes a row's kind, source or date once written.
/// `changes`, not the newest id: a deleted id is taken again.
const ARTIFACT_COUNT_SQL: &str = "
CREATE TABLE IF NOT EXISTS artifact_count (
  source_id INTEGER NOT NULL,
  kind      TEXT NOT NULL,
  live      INTEGER NOT NULL,
  dated     INTEGER NOT NULL,
  changes   INTEGER NOT NULL,
  PRIMARY KEY (source_id, kind)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS artifact_count_insert AFTER INSERT ON windows_artifact
  WHEN NEW.deleted_on IS NULL
  BEGIN
    INSERT INTO artifact_count (source_id, kind, live, dated, changes)
    VALUES (NEW.source_id, NEW.kind, 1, NEW.occurred IS NOT NULL, 1)
    ON CONFLICT (source_id, kind) DO UPDATE SET live = live + 1,
      dated = dated + excluded.dated, changes = changes + 1;
  END;
CREATE TRIGGER IF NOT EXISTS artifact_count_delete AFTER DELETE ON windows_artifact
  WHEN OLD.deleted_on IS NULL
  BEGIN
    UPDATE artifact_count SET live = live - 1,
      dated = dated - (OLD.occurred IS NOT NULL), changes = changes + 1
    WHERE source_id = OLD.source_id AND kind = OLD.kind;
  END;
CREATE TRIGGER IF NOT EXISTS artifact_count_deleted_on AFTER UPDATE OF deleted_on ON windows_artifact
  WHEN (OLD.deleted_on IS NULL) <> (NEW.deleted_on IS NULL)
  BEGIN
    INSERT INTO artifact_count (source_id, kind, live, dated, changes)
    VALUES (NEW.source_id, NEW.kind, 0, 0, 0)
    ON CONFLICT (source_id, kind) DO NOTHING;
    UPDATE artifact_count
    SET live = live + (CASE WHEN NEW.deleted_on IS NULL THEN 1 ELSE -1 END),
        dated = dated + (CASE WHEN NEW.deleted_on IS NULL THEN 1 ELSE -1 END)
                        * (NEW.occurred IS NOT NULL),
        changes = changes + 1
    WHERE source_id = NEW.source_id AND kind = NEW.kind;
  END;
";

/// v63 -> v64 (and a new case): `artifact_count`, filled from the indexes
/// once, never the rows: the live rows from `idx_windows_artifact_origin`
/// (in source and kind order, nothing sorted), then the dated ones of each
/// from `idx_windows_artifact_live`. 2 minutes for 138 million rows.
fn add_artifact_counts(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(ARTIFACT_COUNT_SQL)?;
    conn.execute_batch(
        "DELETE FROM artifact_count;
         INSERT INTO artifact_count (source_id, kind, live, dated, changes)
         SELECT source_id, kind, COUNT(*), 0, 0
         FROM windows_artifact INDEXED BY idx_windows_artifact_origin
         WHERE deleted_on IS NULL GROUP BY source_id, kind;
         UPDATE artifact_count SET dated = (
           SELECT COUNT(*) FROM windows_artifact w INDEXED BY idx_windows_artifact_live
           WHERE w.kind = artifact_count.kind AND w.deleted_on IS NULL
             AND w.occurred IS NOT NULL AND w.source_id = artifact_count.source_id);",
    )?;
    Ok(())
}

/// Before the status bar's and the browsers' counts were kept (`row_count`).
const PRE_ROW_COUNT_VERSION: i64 = 64;
/// Rows counted as they are written, by what counts them (`name`), source
/// and group: `file` (a source's files, not folders: the status bar), `doc`
/// (its documents in the content index, by kind), `browser` (its browsers'
/// live artefacts, by kind and browser: the tree). Counting the tables took
/// up to 13 minutes on a cold case, the case held.
const ROW_COUNT_SQL: &str = "
CREATE TABLE IF NOT EXISTS row_count (
  name      TEXT NOT NULL,
  source_id INTEGER NOT NULL,
  grp       TEXT NOT NULL,
  sub       TEXT NOT NULL,
  n         INTEGER NOT NULL,
  PRIMARY KEY (name, source_id, grp, sub)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS row_count_file_insert AFTER INSERT ON file_ref
  WHEN NEW.is_dir = 0
  BEGIN
    INSERT INTO row_count VALUES ('file', NEW.source_id, '', '', 1)
    ON CONFLICT DO UPDATE SET n = n + 1;
  END;
CREATE TRIGGER IF NOT EXISTS row_count_file_delete AFTER DELETE ON file_ref
  WHEN OLD.is_dir = 0
  BEGIN
    UPDATE row_count SET n = n - 1
    WHERE name = 'file' AND source_id = OLD.source_id AND grp = '' AND sub = '';
  END;
CREATE TRIGGER IF NOT EXISTS row_count_file_update AFTER UPDATE OF is_dir, source_id ON file_ref
  WHEN OLD.is_dir <> NEW.is_dir OR OLD.source_id <> NEW.source_id
  BEGIN
    UPDATE row_count SET n = n - 1
    WHERE OLD.is_dir = 0 AND name = 'file' AND source_id = OLD.source_id AND grp = '' AND sub = '';
    INSERT INTO row_count SELECT 'file', NEW.source_id, '', '', 1 WHERE NEW.is_dir = 0
    ON CONFLICT DO UPDATE SET n = n + 1;
  END;
CREATE TRIGGER IF NOT EXISTS row_count_doc_insert AFTER INSERT ON fulltext_doc
  BEGIN
    INSERT INTO row_count VALUES ('doc', NEW.source_id, NEW.kind, '', 1)
    ON CONFLICT DO UPDATE SET n = n + 1;
  END;
CREATE TRIGGER IF NOT EXISTS row_count_doc_delete AFTER DELETE ON fulltext_doc
  BEGIN
    UPDATE row_count SET n = n - 1
    WHERE name = 'doc' AND source_id = OLD.source_id AND grp = OLD.kind AND sub = '';
  END;
CREATE TRIGGER IF NOT EXISTS row_count_doc_update AFTER UPDATE OF source_id, kind ON fulltext_doc
  WHEN OLD.source_id <> NEW.source_id OR OLD.kind <> NEW.kind
  BEGIN
    UPDATE row_count SET n = n - 1
    WHERE name = 'doc' AND source_id = OLD.source_id AND grp = OLD.kind AND sub = '';
    INSERT INTO row_count VALUES ('doc', NEW.source_id, NEW.kind, '', 1)
    ON CONFLICT DO UPDATE SET n = n + 1;
  END;
CREATE TRIGGER IF NOT EXISTS row_count_browser_insert AFTER INSERT ON windows_artifact
  WHEN NEW.deleted_on IS NULL AND NEW.kind LIKE 'browsers.%'
  BEGIN
    INSERT INTO row_count VALUES ('browser', NEW.source_id, NEW.kind,
      COALESCE(json_extract(NEW.data, '$.web_browser'), ''), 1)
    ON CONFLICT DO UPDATE SET n = n + 1;
  END;
CREATE TRIGGER IF NOT EXISTS row_count_browser_delete AFTER DELETE ON windows_artifact
  WHEN OLD.deleted_on IS NULL AND OLD.kind LIKE 'browsers.%'
  BEGIN
    UPDATE row_count SET n = n - 1
    WHERE name = 'browser' AND source_id = OLD.source_id AND grp = OLD.kind
      AND sub = COALESCE(json_extract(OLD.data, '$.web_browser'), '');
  END;
CREATE TRIGGER IF NOT EXISTS row_count_browser_deleted_on AFTER UPDATE OF deleted_on ON windows_artifact
  WHEN NEW.kind LIKE 'browsers.%' AND (OLD.deleted_on IS NULL) <> (NEW.deleted_on IS NULL)
  BEGIN
    INSERT INTO row_count VALUES ('browser', NEW.source_id, NEW.kind,
      COALESCE(json_extract(NEW.data, '$.web_browser'), ''),
      CASE WHEN NEW.deleted_on IS NULL THEN 1 ELSE -1 END)
    ON CONFLICT DO UPDATE SET n = n + excluded.n;
  END;
";

/// v64 -> v65 (and a new case): `row_count`, filled once -- the files and
/// documents from their indexes, the browsers' rows from the rows.
fn add_row_counts(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(ROW_COUNT_SQL)?;
    conn.execute_batch(
        "DELETE FROM row_count;
         INSERT INTO row_count
         SELECT 'file', source_id, '', '', COUNT(*) FROM file_ref INDEXED BY idx_file_ref_kind
         WHERE is_dir = 0 GROUP BY source_id;
         INSERT INTO row_count
         SELECT 'doc', source_id, kind, '', COUNT(*) FROM fulltext_doc
         GROUP BY source_id, kind;
         INSERT INTO row_count
         SELECT 'browser', source_id, kind, COALESCE(json_extract(data, '$.web_browser'), ''), COUNT(*)
         FROM windows_artifact
         WHERE deleted_on IS NULL AND kind >= 'browsers.' AND kind < 'browsers/'
         GROUP BY 2, 3, 4;",
    )?;
    Ok(())
}

/// Before `idx_windows_artifact_kind` went.
const PRE_DROP_ARTIFACT_KIND_INDEX_VERSION: i64 = 65;
/// v65 -> v66 (and a new case): `idx_windows_artifact_kind(source_id, kind)`
/// goes -- the partial `idx_windows_artifact_origin(source_id, kind, ...)`
/// serves the same live rows, `idx_windows_artifact_live` the deletions by
/// kind (`reset::reset_source` too): 3.8 GB of 88 in a case of 138 million
/// rows, and one index fewer written for each.
fn drop_artifact_kind_index(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch("DROP INDEX IF EXISTS idx_windows_artifact_kind;")?;
    Ok(())
}

/// Before `file_ref` kept its name and dates packed ([`FILE_REF_TABLE_SQL`]).
const PRE_PACKED_FILE_REF_VERSION: i64 = 66;
/// v66 -> v67: `file_ref` rebuilt in its packed form ([`FILE_REF_TABLE_SQL`]),
/// the rows and ids as they were -- SQLite's procedure for a table others
/// reference, as [`migrate_to_file_table`]: foreign keys off, the new table
/// under another name, copied, the old one dropped (its indexes and the
/// `row_count` triggers with it, made again), the new one renamed into place,
/// all in one transaction. The old table's pages are left free: "Compacter le
/// cas" gives them back.
fn pack_file_ref(conn: &Connection) -> Result<(), CaseError> {
    use super::file_refs::{packed_date, packed_name};
    let (kept, len) = packed_name("name", "path");
    let (created, modified, accessed) = (
        packed_date("created"),
        packed_date("modified"),
        packed_date("accessed"),
    );
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let migrated = (|| -> Result<(), CaseError> {
        conn.execute_batch("BEGIN;")?;
        conn.execute_batch(&FILE_REF_TABLE_SQL.replacen(
            "CREATE TABLE file_ref (",
            "CREATE TABLE file_ref_v67 (",
            1,
        ))?;
        conn.execute_batch(&format!(
            "INSERT INTO file_ref_v67 (id, source_id, parent_file_id, address, name_kept, name_len,
               path, is_dir, is_deleted, is_virtual, fs_node_id, size_bytes, created_s, modified_s,
               accessed_s, deleted_on, attributes, time_basis)
             SELECT id, source_id, parent_file_id, address, {kept}, {len}, path, is_dir,
               is_deleted, is_virtual, fs_node_id, size_bytes, {created}, {modified}, {accessed},
               deleted_on, attributes, time_basis
             FROM file_ref ORDER BY id;
             DROP TABLE file_ref;
             ALTER TABLE file_ref_v67 RENAME TO file_ref;"
        ))?;
        conn.execute_batch(FILE_TABLE_EXTRAS_SQL)?;
        conn.execute_batch(TREATABLE_INDEX_SQL)?;
        conn.execute_batch(FILE_KIND_INDEX_SQL)?;
        conn.execute_batch(ROW_COUNT_SQL)?;
        conn.pragma_update(None, "user_version", PRE_RECIPIENT_LIST_VERSION)?;
        conn.execute_batch("COMMIT;")?;
        Ok(())
    })();
    if migrated.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    migrated
}

/// Before a mail's long recipient lists were kept once ([`add_recipient_lists`]).
const PRE_RECIPIENT_LIST_VERSION: i64 = 67;
/// A message's recipients (`to_text`, `cc_text`) of at least this many bytes
/// are kept in `mail_recipient_list`, once for every message that has them.
pub(crate) const RECIPIENT_LIST_MIN: usize = 256;
const RECIPIENT_LIST_SQL: &str = "
CREATE TABLE IF NOT EXISTS mail_recipient_list (
  id   INTEGER PRIMARY KEY,
  text TEXT NOT NULL UNIQUE
);
";
/// v67 -> v68 (and a new case): a message's long recipient list is kept once
/// (`mail_recipient_list`, `mail_message.to_list`/`cc_list`, its own column
/// then NULL) -- a mailing list's hundreds of addresses were repeated on each
/// of its messages: 655 MB of a 1.4 GB case for 3 835 lists of 29 MB.
fn add_recipient_lists(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(RECIPIENT_LIST_SQL)?;
    add_column_if_missing(conn, "mail_message", "to_list", "INTEGER")?;
    add_column_if_missing(conn, "mail_message", "cc_list", "INTEGER")?;
    let min = RECIPIENT_LIST_MIN;
    conn.execute_batch(&format!(
        "INSERT OR IGNORE INTO mail_recipient_list (text)
           SELECT to_text FROM mail_message WHERE length(CAST(to_text AS BLOB)) >= {min}
           UNION SELECT cc_text FROM mail_message WHERE length(CAST(cc_text AS BLOB)) >= {min};
         UPDATE mail_message
           SET to_list = (SELECT id FROM mail_recipient_list WHERE text = to_text), to_text = NULL
           WHERE length(CAST(to_text AS BLOB)) >= {min};
         UPDATE mail_message
           SET cc_list = (SELECT id FROM mail_recipient_list WHERE text = cc_text), cc_text = NULL
           WHERE length(CAST(cc_text AS BLOB)) >= {min};"
    ))?;
    Ok(())
}

/// Before the case had its own certificates ([`add_certificates`]).
const PRE_CERTIFICATE_VERSION: i64 = 68;
const CERTIFICATE_SQL: &str = "
CREATE TABLE IF NOT EXISTS case_certificate (
  id          INTEGER PRIMARY KEY,
  thumbprint  TEXT NOT NULL UNIQUE,
  subject     TEXT NOT NULL,
  issuer      TEXT NOT NULL,
  serial      TEXT NOT NULL,
  not_before  TEXT NOT NULL,
  not_after   TEXT NOT NULL,
  certificate BLOB NOT NULL,
  private_key BLOB,
  origin      TEXT NOT NULL,
  created_on  TEXT NOT NULL,
  deleted_on  TEXT
);
";
/// v68 -> v69 (and a new case): the case's certificates and their private keys
/// (`case::certificates`), imported or found in the evidence.
fn add_certificates(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(CERTIFICATE_SQL)?;
    Ok(())
}

/// Before `artifact_count` kept each kind's newest live row ([`add_artifact_heads`]).
const PRE_ARTIFACT_HEAD_VERSION: i64 = 69;
/// `artifact_count`'s triggers again, keeping `head` too: the highest id
/// written live for the source and kind (0 once none is left). A row
/// deleted below the top leaves `head` where it was: what the content index
/// compares it with (`fulltext::heads`) was read from the same column.
const ARTIFACT_HEAD_SQL: &str = "
DROP TRIGGER IF EXISTS artifact_count_insert;
DROP TRIGGER IF EXISTS artifact_count_delete;
DROP TRIGGER IF EXISTS artifact_count_deleted_on;
CREATE TRIGGER artifact_count_insert AFTER INSERT ON windows_artifact
  WHEN NEW.deleted_on IS NULL
  BEGIN
    INSERT INTO artifact_count (source_id, kind, live, dated, changes, head)
    VALUES (NEW.source_id, NEW.kind, 1, NEW.occurred IS NOT NULL, 1, NEW.id)
    ON CONFLICT (source_id, kind) DO UPDATE SET live = live + 1,
      dated = dated + excluded.dated, changes = changes + 1,
      head = MAX(head, excluded.head);
  END;
CREATE TRIGGER artifact_count_delete AFTER DELETE ON windows_artifact
  WHEN OLD.deleted_on IS NULL
  BEGIN
    UPDATE artifact_count SET live = live - 1,
      dated = dated - (OLD.occurred IS NOT NULL), changes = changes + 1,
      head = CASE WHEN live = 1 THEN 0 ELSE head END
    WHERE source_id = OLD.source_id AND kind = OLD.kind;
  END;
CREATE TRIGGER artifact_count_deleted_on AFTER UPDATE OF deleted_on ON windows_artifact
  WHEN (OLD.deleted_on IS NULL) <> (NEW.deleted_on IS NULL)
  BEGIN
    INSERT INTO artifact_count (source_id, kind, live, dated, changes)
    VALUES (NEW.source_id, NEW.kind, 0, 0, 0)
    ON CONFLICT (source_id, kind) DO NOTHING;
    UPDATE artifact_count
    SET live = live + (CASE WHEN NEW.deleted_on IS NULL THEN 1 ELSE -1 END),
        dated = dated + (CASE WHEN NEW.deleted_on IS NULL THEN 1 ELSE -1 END)
                        * (NEW.occurred IS NOT NULL),
        changes = changes + 1,
        head = CASE WHEN NEW.deleted_on IS NULL THEN MAX(head, NEW.id)
                    WHEN live = 1 THEN 0 ELSE head END
    WHERE source_id = NEW.source_id AND kind = NEW.kind;
  END;
";
/// v69 -> v70 (and a new case): `artifact_count.head`, so the content index's
/// newest artefact of a source is read from a few rows: `MAX(id)` over a
/// source's rows has no index in that order, and the status bar spent 2
/// minutes on it for 138 million rows at each refresh, the case held. Filled
/// once from `idx_windows_artifact_origin` (2 minutes for those rows).
pub(crate) fn add_artifact_heads(conn: &Connection) -> Result<(), CaseError> {
    add_column_if_missing(conn, "artifact_count", "head", "INTEGER NOT NULL DEFAULT 0")?;
    conn.execute_batch(ARTIFACT_HEAD_SQL)?;
    conn.execute_batch(
        "UPDATE artifact_count SET head = m.head
         FROM (SELECT source_id, kind, MAX(id) AS head
               FROM windows_artifact INDEXED BY idx_windows_artifact_origin
               WHERE deleted_on IS NULL GROUP BY source_id, kind) AS m
         WHERE m.source_id = artifact_count.source_id AND m.kind = artifact_count.kind;",
    )?;
    Ok(())
}

/// v62 -> v63: the FTS5 index goes -- its words cannot be carried over (it
/// never kept the text), so its documents and the record of what the runs
/// covered go with it, and the content is indexed again into Tantivy. The
/// files found with no text stay marked (that holds for any index).
fn leave_fts5(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS fulltext;
         DELETE FROM fulltext_doc;
         DELETE FROM fulltext_run;",
    )?;
    conn.execute_batch(FULLTEXT_GONE_SQL)?;
    Ok(())
}

fn add_fulltext_words_of(conn: &Connection) -> Result<(), CaseError> {
    add_column_if_missing(conn, "fulltext_doc", "words_of", "INTEGER")?;
    conn.execute_batch(FULLTEXT_WORDS_OF_INDEX_SQL)?;
    Ok(())
}
const FULLTEXT_NO_TEXT_SQL: &str = "
CREATE TABLE IF NOT EXISTS fulltext_no_text (
  file_id   INTEGER PRIMARY KEY,
  source_id INTEGER NOT NULL REFERENCES source(id),
  ocr       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_fulltext_no_text_source ON fulltext_no_text(source_id);
";
const ORPHANS_RENAME_SQL: &str = "
UPDATE file_ref SET path = '/[orphans]' || substr(path, 14)
  WHERE path = '/$OrphanFiles' OR path LIKE '/$OrphanFiles/%';
UPDATE file_ref SET name = '[orphans]' WHERE path = '/[orphans]';
";
/// [`ORPHANS_RENAME_SQL`] on the file table as it is: since v67 its name is
/// stored packed (a case brought back to an older version by a test has it).
fn rename_orphans(conn: &Connection) -> Result<(), CaseError> {
    let packed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('file_ref') WHERE name = 'name_kept')",
        [],
        |row| row.get(0),
    )?;
    if packed {
        conn.execute_batch(
            &ORPHANS_RENAME_SQL.replace("SET name = ", "SET name_len = NULL, name_kept = "),
        )?;
    } else {
        conn.execute_batch(ORPHANS_RENAME_SQL)?;
    }
    Ok(())
}
const CARVING_SQL: &str = "
CREATE TABLE IF NOT EXISTS carved_source (
  source_id  INTEGER PRIMARY KEY REFERENCES source(id),
  scanned_on TEXT NOT NULL,
  files      INTEGER NOT NULL,
  unreadable INTEGER NOT NULL DEFAULT 0,
  truncated  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS carved_file (
  source_id INTEGER NOT NULL REFERENCES source(id),
  offset    INTEGER NOT NULL,
  size      INTEGER NOT NULL,
  kind      TEXT NOT NULL,
  extension TEXT NOT NULL,
  PRIMARY KEY (source_id, offset)
) WITHOUT ROWID;
";
const KIND_TABLES: [&str; 3] = ["text_search_hit", "fulltext_doc", "fulltext_run"];
const MESSENGER_TAG_SQL: &str = "
CREATE TABLE IF NOT EXISTS messenger_tag (
  tag_id     INTEGER NOT NULL REFERENCES tag(id),
  source_id  INTEGER NOT NULL REFERENCES source(id),
  file_id    INTEGER NOT NULL,
  row_id     INTEGER NOT NULL,
  tagged_on  TEXT NOT NULL,
  deleted_on TEXT,
  PRIMARY KEY (tag_id, file_id, row_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_messenger_tag_message ON messenger_tag(file_id, row_id)
  WHERE deleted_on IS NULL;
CREATE INDEX IF NOT EXISTS idx_messenger_message_row ON messenger_message(row_id)
  WHERE deleted_on IS NULL;
";
/// The profile pictures of people, groups and accounts: reduced to a miniature
/// (`data`, a JPEG), with the file of the volume it came from when it had one.
const MESSENGER_PICTURE_SQL: &str = "
CREATE TABLE IF NOT EXISTS messenger_picture (
  account_id INTEGER NOT NULL REFERENCES messenger_account(id),
  owner      TEXT NOT NULL CHECK (owner IN ('account', 'contact', 'chat')),
  key        TEXT NOT NULL,
  path       TEXT,
  file_id    INTEGER REFERENCES file_ref(id),
  data       BLOB,
  PRIMARY KEY (account_id, owner, key)
) WITHOUT ROWID;
";
const MESSENGER_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS messenger_account (
  id          INTEGER PRIMARY KEY,
  source_id   INTEGER NOT NULL REFERENCES source(id),
  app         TEXT NOT NULL,
  identifier  TEXT,
  name        TEXT,
  file_id     INTEGER REFERENCES file_ref(id),
  root        TEXT,
  details     TEXT,
  deleted_on  TEXT
);
CREATE INDEX IF NOT EXISTS idx_messenger_account_source ON messenger_account(source_id, deleted_on);
CREATE TABLE IF NOT EXISTS messenger_chat (
  id            INTEGER PRIMARY KEY,
  account_id    INTEGER NOT NULL REFERENCES messenger_account(id),
  key           TEXT NOT NULL,
  kind          TEXT NOT NULL,
  name          TEXT,
  archived      INTEGER NOT NULL DEFAULT 0,
  hidden        INTEGER NOT NULL DEFAULT 0,
  removed       INTEGER NOT NULL DEFAULT 0,
  unread        INTEGER NOT NULL DEFAULT 0,
  last_message  TEXT,
  created       TEXT,
  creator       TEXT,
  message_count INTEGER NOT NULL DEFAULT 0,
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_messenger_chat_account ON messenger_chat(account_id, deleted_on);
CREATE TABLE IF NOT EXISTS messenger_member (
  id          INTEGER PRIMARY KEY,
  chat_id     INTEGER NOT NULL REFERENCES messenger_chat(id),
  identifier  TEXT NOT NULL,
  name        TEXT,
  admin       INTEGER NOT NULL DEFAULT 0,
  active      INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_messenger_member_chat ON messenger_member(chat_id);
CREATE TABLE IF NOT EXISTS messenger_message (
  id            INTEGER PRIMARY KEY,
  chat_id       INTEGER NOT NULL REFERENCES messenger_chat(id),
  row_id        INTEGER NOT NULL,
  message_id    TEXT,
  from_me       INTEGER NOT NULL DEFAULT 0,
  sender        TEXT,
  sender_name   TEXT,
  sent          TEXT,
  kind          TEXT NOT NULL,
  body          TEXT,
  status        INTEGER,
  starred       INTEGER NOT NULL DEFAULT 0,
  event         INTEGER,
  att_path      TEXT,
  att_thumb     TEXT,
  att_url       TEXT,
  att_title     TEXT,
  att_size      INTEGER,
  att_duration  INTEGER,
  att_latitude  REAL,
  att_longitude REAL,
  att_contact   TEXT,
  att_file_id   INTEGER REFERENCES file_ref(id),
  att_thumb_file_id INTEGER REFERENCES file_ref(id),
  att_key       TEXT,
  att_thumb_data BLOB,
  quote         TEXT,
  reactions     TEXT,
  edits         TEXT,
  receipts      TEXT,
  forwarded     INTEGER,
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_messenger_message_chat
  ON messenger_message(chat_id, sent, id, deleted_on);
CREATE TABLE IF NOT EXISTS messenger_contact (
  id            INTEGER PRIMARY KEY,
  account_id    INTEGER NOT NULL REFERENCES messenger_account(id),
  identifier    TEXT NOT NULL,
  name          TEXT,
  push_name     TEXT,
  phone         TEXT,
  phone_label   TEXT,
  lid           TEXT,
  about         TEXT,
  about_date    TEXT,
  last_seen     TEXT,
  address_book  INTEGER NOT NULL DEFAULT 0,
  chat_count    INTEGER NOT NULL DEFAULT 0,
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_messenger_contact_account ON messenger_contact(account_id, deleted_on);
";

/// Files and folders of each source: counting the files, or finding a
/// source's newest row (`MAX(id)`, once per `is_dir`), reads the index alone.
const FILE_KIND_INDEX_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_file_ref_kind ON file_ref(source_id, is_dir);
";
const PERCEPTUAL_SQL: &str = "
CREATE TABLE IF NOT EXISTS file_perceptual (
  id           INTEGER PRIMARY KEY,
  file_id      INTEGER NOT NULL REFERENCES file_ref(id),
  algorithm    TEXT NOT NULL,
  frame        INTEGER NOT NULL DEFAULT 0,
  orientations INTEGER NOT NULL DEFAULT 1,
  hash         BLOB NOT NULL,
  quality      INTEGER NOT NULL DEFAULT 0,
  computed_on  TEXT NOT NULL,
  deleted_on   TEXT
);
CREATE INDEX IF NOT EXISTS idx_file_perceptual_file ON file_perceptual(file_id);
CREATE TABLE IF NOT EXISTS file_perceptual_state (
  file_id      INTEGER PRIMARY KEY REFERENCES file_ref(id),
  state        TEXT NOT NULL CHECK (state IN ('ok', 'none', 'failed')),
  algorithms   TEXT NOT NULL,
  frames       INTEGER NOT NULL,
  orientations INTEGER NOT NULL,
  min_side     INTEGER NOT NULL,
  computed_on  TEXT NOT NULL
);
";
const FULLTEXT_RUN_SQL: &str = "
CREATE TABLE IF NOT EXISTS fulltext_run (
  source_id  INTEGER NOT NULL REFERENCES source(id),
  kind       TEXT NOT NULL CHECK (kind IN ('file', 'mail', 'artifact', 'messenger')),
  through    INTEGER NOT NULL,
  indexed_on TEXT NOT NULL,
  PRIMARY KEY (source_id, kind)
) WITHOUT ROWID;
";

const RAW_SEARCH_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS raw_search (
  id             INTEGER PRIMARY KEY,
  query          TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('text', 'hex')),
  case_sensitive INTEGER NOT NULL DEFAULT 0,
  encodings      TEXT NOT NULL DEFAULT '',
  sources        TEXT NOT NULL DEFAULT '',
  hits           INTEGER NOT NULL DEFAULT 0,
  state          TEXT NOT NULL DEFAULT 'running'
                 CHECK (state IN ('running', 'done', 'cancelled', 'failed', 'capped')),
  note           TEXT,
  created_on     TEXT NOT NULL,
  deleted_on     TEXT
);
CREATE TABLE IF NOT EXISTS raw_search_hit (
  id            INTEGER PRIMARY KEY,
  search_id     INTEGER NOT NULL REFERENCES raw_search(id),
  source_id     INTEGER NOT NULL REFERENCES source(id),
  offset        INTEGER NOT NULL,
  length        INTEGER NOT NULL,
  encodings     TEXT NOT NULL,
  context       BLOB NOT NULL,
  context_start INTEGER NOT NULL,
  volume_id     INTEGER REFERENCES source(id),
  file_id       INTEGER REFERENCES file_ref(id),
  file_offset   INTEGER,
  place         TEXT NOT NULL DEFAULT 'outside'
                CHECK (place IN ('file', 'slack', 'record', 'volume', 'outside'))
);
CREATE INDEX IF NOT EXISTS idx_raw_search_hit ON raw_search_hit(search_id, source_id, offset);
";

/// What a document's text is kept as, when reading it again costs more than
/// storing it: the text an OCR run made of a picture (the evidence has none).
const PRE_FULLTEXT_TEXT_VERSION: i64 = 31;
const FULLTEXT_TEXT_SQL: &str = "ALTER TABLE fulltext_doc ADD COLUMN text TEXT";

/// The full-text index (9.3): `fulltext_doc` says what each indexed document
/// is (a file, a mail message by its mailbox and offset, an artefact by its
/// identity -- never by an id a new run would change), the FTS5 table holds
/// the words. Contentless (the text stays in the evidence, read again for a
/// result's excerpt) with `contentless_delete`, so a document is removed by
/// its row id; `unicode61` folding case and diacritics; the positions are kept
/// (phrase search). Derived data, replaced by each run, purged with a source.
const FULLTEXT_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS fulltext_doc (
  id         INTEGER PRIMARY KEY,
  source_id  INTEGER NOT NULL REFERENCES source(id),
  kind       TEXT NOT NULL CHECK (kind IN ('file', 'mail', 'artifact', 'messenger')),
  file_id    INTEGER NOT NULL DEFAULT 0,
  ref        TEXT NOT NULL DEFAULT '',
  title      TEXT NOT NULL DEFAULT '',
  chars      INTEGER NOT NULL DEFAULT 0,
  created_on TEXT NOT NULL,
  text       TEXT
);
CREATE INDEX IF NOT EXISTS idx_fulltext_doc_source ON fulltext_doc(source_id, kind, file_id);
CREATE VIRTUAL TABLE IF NOT EXISTS fulltext USING fts5(
  title, people, body, files,
  tokenize = 'unicode61 remove_diacritics 2', content = '', contentless_delete = 1
);
";

pub const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;

CREATE TABLE case_info (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  reference        TEXT NOT NULL,
  display_timezone TEXT,
  created_on       TEXT NOT NULL,
  app_version      TEXT NOT NULL
);

CREATE TABLE case_field (
  name  TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE host (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  kind       TEXT,
  notes      TEXT,
  created_on TEXT NOT NULL,
  deleted_on TEXT
);

CREATE TABLE source (
  id               INTEGER PRIMARY KEY,
  host_id          INTEGER NOT NULL REFERENCES host(id),
  display_name     TEXT NOT NULL,
  backend_kind     TEXT NOT NULL,
  origin_path      TEXT,
  device_id        TEXT,
  volume_uuid      TEXT,
  parent_source_id INTEGER REFERENCES source(id),
  device_kind      TEXT,
  is_snapshot      INTEGER NOT NULL DEFAULT 0,
  size_bytes       INTEGER,
  display_timezone TEXT,
  partition_offset INTEGER,
  created_on       INTEGER,
  modified_on      INTEGER,
  accessed_on      INTEGER,
  added_on         TEXT NOT NULL,
  deleted_on       TEXT
);
CREATE INDEX idx_source_host ON source(host_id);
CREATE INDEX idx_source_origin ON source(origin_path);
CREATE INDEX idx_source_device ON source(device_id);
CREATE INDEX idx_source_volume ON source(volume_uuid);
CREATE INDEX idx_source_parent ON source(parent_source_id);

CREATE TABLE artifact (
  id          INTEGER PRIMARY KEY,
  key         TEXT NOT NULL UNIQUE,
  name        TEXT NOT NULL,
  category    TEXT NOT NULL,
  result_kind TEXT NOT NULL CHECK (result_kind IN ('extracted', 'analysis')),
  plugin_id   TEXT
);

CREATE TABLE artifact_version (
  id          INTEGER PRIMARY KEY,
  artifact_id INTEGER NOT NULL REFERENCES artifact(id),
  version     INTEGER NOT NULL,
  UNIQUE (artifact_id, version)
);

CREATE TABLE fragment_definition (
  id                  INTEGER PRIMARY KEY,
  artifact_version_id INTEGER NOT NULL REFERENCES artifact_version(id),
  name                TEXT NOT NULL,
  value_type          TEXT NOT NULL CHECK (value_type IN ('string', 'int', 'float', 'date')),
  ordinal             INTEGER NOT NULL,
  is_key              INTEGER NOT NULL DEFAULT 0,
  UNIQUE (artifact_version_id, name)
);

CREATE TABLE treatment_run (
  id                  INTEGER PRIMARY KEY,
  artifact_version_id INTEGER NOT NULL REFERENCES artifact_version(id),
  source_id           INTEGER REFERENCES source(id),
  started_on          TEXT NOT NULL,
  finished_on         TEXT,
  status              TEXT NOT NULL,
  message             TEXT,
  deleted_on          TEXT
);


CREATE TABLE hit (
  id                  INTEGER PRIMARY KEY,
  run_id              INTEGER NOT NULL REFERENCES treatment_run(id),
  artifact_version_id INTEGER NOT NULL REFERENCES artifact_version(id),
  source_id           INTEGER REFERENCES source(id),
  file_id             INTEGER REFERENCES file_ref(id),
  parent_hit_id       INTEGER REFERENCES hit(id),
  deleted_on          TEXT
);
CREATE INDEX idx_hit_run ON hit(run_id);
CREATE INDEX idx_hit_source ON hit(source_id);
CREATE INDEX idx_hit_av ON hit(artifact_version_id);
CREATE INDEX idx_hit_file ON hit(file_id);

CREATE TABLE hit_fragment_string (
  hit_id        INTEGER NOT NULL REFERENCES hit(id),
  definition_id INTEGER NOT NULL REFERENCES fragment_definition(id),
  value         TEXT NOT NULL,
  PRIMARY KEY (hit_id, definition_id)
) WITHOUT ROWID;

CREATE TABLE hit_fragment_int (
  hit_id        INTEGER NOT NULL REFERENCES hit(id),
  definition_id INTEGER NOT NULL REFERENCES fragment_definition(id),
  value         INTEGER NOT NULL,
  PRIMARY KEY (hit_id, definition_id)
) WITHOUT ROWID;

CREATE TABLE hit_fragment_float (
  hit_id        INTEGER NOT NULL REFERENCES hit(id),
  definition_id INTEGER NOT NULL REFERENCES fragment_definition(id),
  value         REAL NOT NULL,
  PRIMARY KEY (hit_id, definition_id)
) WITHOUT ROWID;

CREATE TABLE hit_fragment_date (
  hit_id        INTEGER NOT NULL REFERENCES hit(id),
  definition_id INTEGER NOT NULL REFERENCES fragment_definition(id),
  value         TEXT NOT NULL,
  PRIMARY KEY (hit_id, definition_id)
) WITHOUT ROWID;

CREATE VIEW hit_fragment AS
  SELECT hit_id, definition_id, 'string' AS value_type, value FROM hit_fragment_string
  UNION ALL SELECT hit_id, definition_id, 'int',   CAST(value AS TEXT) FROM hit_fragment_int
  UNION ALL SELECT hit_id, definition_id, 'float', CAST(value AS TEXT) FROM hit_fragment_float
  UNION ALL SELECT hit_id, definition_id, 'date',  value               FROM hit_fragment_date;

CREATE TABLE tag (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  color      TEXT,
  deleted_on TEXT
);

CREATE TABLE file_tag (
  tag_id    INTEGER NOT NULL REFERENCES tag(id),
  file_id   INTEGER NOT NULL REFERENCES file_ref(id),
  tagged_on TEXT NOT NULL,
  deleted_on TEXT,
  PRIMARY KEY (tag_id, file_id)
) WITHOUT ROWID;

CREATE TABLE hit_tag (
  tag_id    INTEGER NOT NULL REFERENCES tag(id),
  hit_id    INTEGER NOT NULL REFERENCES hit(id),
  tagged_on TEXT NOT NULL,
  deleted_on TEXT,
  PRIMARY KEY (tag_id, hit_id)
) WITHOUT ROWID;

CREATE TABLE file_note (
  id         INTEGER PRIMARY KEY,
  file_id    INTEGER NOT NULL REFERENCES file_ref(id),
  body       TEXT NOT NULL,
  created_on TEXT NOT NULL,
  deleted_on TEXT
);

CREATE TABLE hit_note (
  id         INTEGER PRIMARY KEY,
  hit_id     INTEGER NOT NULL REFERENCES hit(id),
  body       TEXT NOT NULL,
  created_on TEXT NOT NULL,
  deleted_on TEXT
);

CREATE TABLE source_tag (
  tag_id     INTEGER NOT NULL REFERENCES tag(id),
  source_id  INTEGER NOT NULL REFERENCES source(id),
  tagged_on  TEXT NOT NULL,
  deleted_on TEXT,
  PRIMARY KEY (tag_id, source_id)
) WITHOUT ROWID;

CREATE TABLE source_note (
  id         INTEGER PRIMARY KEY,
  source_id  INTEGER NOT NULL REFERENCES source(id),
  body       TEXT NOT NULL,
  created_on TEXT NOT NULL,
  deleted_on TEXT
);

CREATE TABLE source_hash (
  id          INTEGER PRIMARY KEY,
  source_id   INTEGER NOT NULL REFERENCES source(id),
  algorithm   TEXT NOT NULL,
  digest_hex  TEXT NOT NULL,
  computed_on TEXT NOT NULL,
  deleted_on  TEXT
);

CREATE TABLE volume_usage_period (
  id          INTEGER PRIMARY KEY,
  source_id   INTEGER NOT NULL REFERENCES source(id),
  period_json TEXT NOT NULL,
  origin      TEXT NOT NULL,
  computed_on TEXT NOT NULL,
  deleted_on  TEXT
);

CREATE TABLE ui_state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE case_secret (
  id          INTEGER PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('password', 'recovery_key', 'bek', 'keyfile')),
  label       TEXT NOT NULL,
  secret_data BLOB NOT NULL,
  created_on  TEXT NOT NULL,
  deleted_on  TEXT
);

CREATE TABLE file_type (
  id            INTEGER PRIMARY KEY,
  file_id       INTEGER NOT NULL REFERENCES file_ref(id),
  label         TEXT NOT NULL,
  category      TEXT NOT NULL,
  status        TEXT NOT NULL,
  computed_on   TEXT NOT NULL,
  deleted_on    TEXT
);

CREATE INDEX idx_file_type_file ON file_type(file_id);

CREATE TABLE file_hash (
  id          INTEGER PRIMARY KEY,
  file_id     INTEGER NOT NULL REFERENCES file_ref(id),
  algorithm   TEXT NOT NULL,
  digest      TEXT NOT NULL,
  computed_on TEXT NOT NULL,
  deleted_on  TEXT
);

CREATE INDEX idx_file_hash_file ON file_hash(file_id, algorithm);

"#;

/// Which case secret unlocked an encrypted source (a BitLocker volume).
/// Additive; created at case creation too (`apply`).
/// What "Comparaison de hash" found: one row per (file, hash base) match,
/// with the base's name and category as they were, and the digest that
/// matched -- a file in several bases has several rows. A new comparison
/// supersedes a source's rows by soft deletion. Additive; created at case
/// creation too (`apply`).
const HASH_MATCH_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS file_hash_match (
  id          INTEGER PRIMARY KEY,
  file_id     INTEGER NOT NULL REFERENCES file_ref(id),
  base_id     TEXT NOT NULL,
  base_name   TEXT NOT NULL,
  category    TEXT NOT NULL,
  algorithm   TEXT NOT NULL,
  digest      TEXT NOT NULL,
  matched_on  TEXT NOT NULL,
  deleted_on  TEXT
);
CREATE INDEX IF NOT EXISTS idx_file_hash_match_file ON file_hash_match(file_id);
";

/// Which file each Explorer thumbnail was made from, as the Windows Search
/// index recorded it (derived data: reading an index again replaces its
/// rows). Additive; created at case creation too (`apply`).
const THUMBNAIL_ORIGIN_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS thumbnail_origin (
  id            INTEGER PRIMARY KEY,
  index_file_id INTEGER NOT NULL REFERENCES file_ref(id),
  cache_id      TEXT NOT NULL,
  path          TEXT,
  display_path  TEXT,
  size          INTEGER,
  modified      TEXT,
  created       TEXT,
  accessed      TEXT,
  owner         TEXT,
  computer      TEXT
);
CREATE INDEX IF NOT EXISTS idx_thumbnail_origin_id ON thumbnail_origin(cache_id);
CREATE INDEX IF NOT EXISTS idx_thumbnail_origin_file ON thumbnail_origin(index_file_id);
";

/// What the "Artefacts Windows" treatment read out of a source's files: one
/// row per interpreted record, its columns in `data` (JSON, by column id of
/// the artefact catalogue) and where it came from (`origin_*`). A run
/// replaces its kinds' rows for a source (soft-deleted, never duplicated).
/// Additive; created at case creation too (`apply`).
const WINDOWS_ARTIFACT_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS windows_artifact (
  id             INTEGER PRIMARY KEY,
  source_id      INTEGER NOT NULL REFERENCES source(id),
  kind           TEXT NOT NULL,
  user_name      TEXT,
  occurred       TEXT,
  title          TEXT,
  data           TEXT NOT NULL,
  origin_file_id INTEGER REFERENCES file_ref(id),
  origin_path    TEXT,
  origin_locator TEXT,
  created_on     TEXT NOT NULL,
  deleted_on     TEXT
);
CREATE INDEX IF NOT EXISTS idx_windows_artifact_kind ON windows_artifact(source_id, kind);
CREATE INDEX IF NOT EXISTS idx_windows_artifact_file ON windows_artifact(origin_file_id);
";

/// Mail (`case::mail`): what a mail client's store held, as the "Mail"
/// treatment read it. A profile is a client's profile folder in one source;
/// an account its local storage (and, from the settings, what it is); a
/// folder a mailbox file or directory; a message one message of it, by where
/// its bytes are (`file_id`, `offset`, `length`) -- the raw message is read
/// back from the evidence when shown, never copied here. `mail_file` links
/// the files that gave the results (mailboxes, settings) to the file table.
/// Derived data, replaced by each run like `windows_artifact`.
const MAIL_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS mail_profile (
  id            INTEGER PRIMARY KEY,
  source_id     INTEGER NOT NULL REFERENCES source(id),
  client        TEXT NOT NULL,
  root          TEXT NOT NULL,
  name          TEXT,
  data          TEXT NOT NULL DEFAULT '{}',
  created_on    TEXT NOT NULL,
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_mail_profile_source ON mail_profile(source_id, deleted_on);
CREATE TABLE IF NOT EXISTS mail_account (
  id            INTEGER PRIMARY KEY,
  profile_id    INTEGER NOT NULL REFERENCES mail_profile(id),
  server_dir    TEXT NOT NULL,
  name          TEXT,
  email         TEXT,
  kind          TEXT,
  hostname      TEXT,
  username      TEXT,
  store         TEXT,
  data          TEXT NOT NULL DEFAULT '{}',
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_mail_account_profile ON mail_account(profile_id, deleted_on);
CREATE TABLE IF NOT EXISTS mail_folder (
  id            INTEGER PRIMARY KEY,
  account_id    INTEGER NOT NULL REFERENCES mail_account(id),
  parent_id     INTEGER REFERENCES mail_folder(id),
  name          TEXT NOT NULL,
  path          TEXT NOT NULL,
  special       TEXT,
  file_id       INTEGER REFERENCES file_ref(id),
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_mail_folder_account ON mail_folder(account_id, deleted_on);
CREATE TABLE IF NOT EXISTS mail_message (
  id            INTEGER PRIMARY KEY,
  source_id     INTEGER NOT NULL REFERENCES source(id),
  folder_id     INTEGER NOT NULL REFERENCES mail_folder(id),
  file_id       INTEGER NOT NULL REFERENCES file_ref(id),
  offset        INTEGER NOT NULL,
  length        INTEGER NOT NULL,
  seq           INTEGER NOT NULL,
  subject       TEXT,
  subject_clear TEXT,
  from_name     TEXT,
  from_addr     TEXT,
  to_text       TEXT,
  cc_text       TEXT,
  date          TEXT,
  message_id    TEXT,
  in_reply_to   TEXT,
  refs          TEXT,
  attachments   INTEGER NOT NULL DEFAULT 0,
  flags         INTEGER NOT NULL DEFAULT 0,
  deleted       INTEGER NOT NULL DEFAULT 0,
  pgp           TEXT,
  thread_id     INTEGER,
  thread_pos    INTEGER,
  thread_depth  INTEGER,
  thread_latest TEXT,
  deleted_on    TEXT
);
CREATE INDEX IF NOT EXISTS idx_mail_message_folder ON mail_message(folder_id, deleted_on);
CREATE INDEX IF NOT EXISTS idx_mail_message_source ON mail_message(source_id, deleted_on);
CREATE INDEX IF NOT EXISTS idx_mail_message_file ON mail_message(file_id);
CREATE TABLE IF NOT EXISTS mail_file (
  id            INTEGER PRIMARY KEY,
  profile_id    INTEGER NOT NULL REFERENCES mail_profile(id),
  account_id    INTEGER REFERENCES mail_account(id),
  file_id       INTEGER NOT NULL REFERENCES file_ref(id),
  role          TEXT NOT NULL,
  deleted_on    TEXT,
  UNIQUE(profile_id, account_id, file_id, role)
);
";

/// The live rows of one kind, in date order, with their source: the
/// artefact tables' ids and counts come from it alone
/// (`case::artifact_query`).
const WINDOWS_ARTIFACT_INDEX_SQL: &str = "CREATE INDEX IF NOT EXISTS idx_windows_artifact_live ON windows_artifact(kind, deleted_on, occurred, source_id);";

const SOURCE_UNLOCK_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS source_unlock (
  id          INTEGER PRIMARY KEY,
  source_id   INTEGER NOT NULL REFERENCES source(id),
  secret_id   INTEGER NOT NULL REFERENCES case_secret(id),
  unlocked_on TEXT NOT NULL,
  deleted_on  TEXT
);
CREATE INDEX IF NOT EXISTS idx_source_unlock_source ON source_unlock(source_id);
";

/// A case's journal (§21) lives in its own SQLite file, separate from the
/// main one `[SCHEMA_SQL]` describes — see `Case`'s module doc for why
/// sharing a file with `conn`'s long-lived transaction made journal writes
/// silently fail for the rest of a session once `conn` held the writer
/// lock. `source_id`/`run_id` were `REFERENCES` columns in the old,
/// same-file layout; a plain nullable `INTEGER` here is equivalent in
/// practice (a cross-file reference isn't enforceable at all), so no
/// behavior actually changes. Within one file, foreign keys *are* enforced:
/// rusqlite's bundled SQLite is built with `SQLITE_DEFAULT_FOREIGN_KEYS=1`
/// -- see `migrate_to_file_table` for what that means for a table rebuild.
pub const JOURNAL_SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;

CREATE TABLE journal_entry (
  id        INTEGER PRIMARY KEY,
  logged_on TEXT NOT NULL,
  level     TEXT NOT NULL,
  event     TEXT NOT NULL,
  source_id INTEGER,
  run_id    INTEGER,
  fields    TEXT NOT NULL
);
CREATE INDEX idx_journal_logged_on ON journal_entry(logged_on);
"#;

/// The case's file table (§6.5/§9): one row per file or directory of every
/// volume in the case, identified by `(source_id, address)` -- the entry's
/// own record location within its filesystem (`DirEntry::address`), unique
/// even for two same-named deleted entries. Filled by the volume inventory
/// (`volume_inventory` tracks which volumes are done) and, ahead of it, by
/// tagging/noting an entry. `address` is NULL only for a mark carried over
/// from before v7 (identified by path alone) and not yet re-attached to its
/// exact entry. `deleted_on` is the row's own soft delete; `is_deleted` is
/// the filesystem's (a deleted entry, §24). Kept in its own constant so
/// `apply` and the v7 migration can't drift apart.
///
/// **Since v67 the name and the dates are read, not stored as written**
/// (`file_ref` was 30 % of an ordinary case, these four 110 bytes of its
/// ~300 a row): `name` is the end of `path` (`name_len` characters) unless
/// it is not (`name_kept`); a date `YYYY-MM-DD HH:MM:SS` is kept as seconds
/// counted as if it were UTC (`created_s`...: no column type, so an integer
/// stays one) and given back as the same text, whatever its basis
/// (`time_basis` says which); anything else is kept as written. `name`,
/// `created`, `modified`, `accessed` are virtual columns: read as before,
/// never written (`file_refs::upsert_files` writes the stored ones,
/// `file_refs::packed_name`/`packed_date`).
const FILE_REF_TABLE_SQL: &str = r#"
CREATE TABLE file_ref (
  id             INTEGER PRIMARY KEY,
  source_id      INTEGER NOT NULL REFERENCES source(id),
  parent_file_id INTEGER REFERENCES file_ref(id),
  address        TEXT,
  name_kept      TEXT,
  name_len       INTEGER,
  path           TEXT,
  is_dir         INTEGER NOT NULL DEFAULT 0,
  is_deleted     INTEGER NOT NULL DEFAULT 0,
  is_virtual     INTEGER NOT NULL DEFAULT 0,
  fs_node_id     INTEGER,
  size_bytes     INTEGER,
  created_s,
  modified_s,
  accessed_s,
  deleted_on     TEXT,
  attributes     TEXT,
  time_basis     TEXT,
  name           TEXT GENERATED ALWAYS AS (COALESCE(name_kept, substr(path, -name_len))) VIRTUAL,
  created        TEXT GENERATED ALWAYS AS (CASE typeof(created_s) WHEN 'integer'
                   THEN datetime(created_s, 'unixepoch') ELSE created_s END) VIRTUAL,
  modified       TEXT GENERATED ALWAYS AS (CASE typeof(modified_s) WHEN 'integer'
                   THEN datetime(modified_s, 'unixepoch') ELSE modified_s END) VIRTUAL,
  accessed       TEXT GENERATED ALWAYS AS (CASE typeof(accessed_s) WHEN 'integer'
                   THEN datetime(accessed_s, 'unixepoch') ELSE accessed_s END) VIRTUAL,
  UNIQUE (source_id, address)
);
"#;

/// The file table as v7 made it, which the steps up to v66 expect: `name` and
/// the dates stored as written ([`FILE_REF_TABLE_SQL`] since v67).
const FILE_REF_V7_TABLE_SQL: &str = r#"
CREATE TABLE file_ref (
  id             INTEGER PRIMARY KEY,
  source_id      INTEGER NOT NULL REFERENCES source(id),
  parent_file_id INTEGER REFERENCES file_ref(id),
  address        TEXT,
  name           TEXT,
  path           TEXT,
  is_dir         INTEGER NOT NULL DEFAULT 0,
  is_deleted     INTEGER NOT NULL DEFAULT 0,
  is_virtual     INTEGER NOT NULL DEFAULT 0,
  fs_node_id     INTEGER,
  size_bytes     INTEGER,
  created        TEXT,
  modified       TEXT,
  accessed       TEXT,
  deleted_on     TEXT,
  attributes     TEXT,
  time_basis     TEXT,
  UNIQUE (source_id, address)
);
"#;

/// What goes with [`FILE_REF_TABLE_SQL`]: its indexes, and the per-volume
/// inventory bookkeeping.
const FILE_TABLE_EXTRAS_SQL: &str = r#"
CREATE INDEX idx_file_ref_path ON file_ref(source_id, path);
CREATE INDEX idx_file_ref_parent ON file_ref(parent_file_id);

CREATE TABLE IF NOT EXISTS volume_inventory (
  source_id   INTEGER PRIMARY KEY REFERENCES source(id),
  started_on  TEXT NOT NULL,
  finished_on TEXT,
  file_count  INTEGER NOT NULL DEFAULT 0
);
"#;

/// Applied once, at case creation, inside the caller's transaction.
pub fn apply(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(SCHEMA_SQL)?;
    conn.execute_batch(FILE_REF_TABLE_SQL)?;
    conn.execute_batch(FILE_TABLE_EXTRAS_SQL)?;
    conn.execute_batch(SOURCE_UNLOCK_TABLE_SQL)?;
    conn.execute_batch(HASH_MATCH_TABLE_SQL)?;
    conn.execute_batch(THUMBNAIL_ORIGIN_TABLE_SQL)?;
    conn.execute_batch(WINDOWS_ARTIFACT_TABLE_SQL)?;
    conn.execute_batch(WINDOWS_ARTIFACT_INDEX_SQL)?;
    conn.execute_batch(MAIL_TABLES_SQL)?;
    conn.execute_batch(TREATABLE_INDEX_SQL)?;
    conn.execute_batch(MAIL_THREAD_INDEX_SQL)?;
    conn.execute_batch(ITEM_TAG_TABLES_SQL)?;
    conn.execute_batch(ITEM_TAG_INDEX_SQL)?;
    conn.execute_batch(MAIL_SUMMARY_INDEX_SQL)?;
    conn.execute_batch(FULLTEXT_TABLES_SQL)?;
    conn.execute_batch(RAW_SEARCH_TABLES_SQL)?;
    conn.execute_batch(TEXT_SEARCH_TABLES_SQL)?;
    conn.execute_batch(SEARCH_TAG_TABLE_SQL)?;
    conn.execute_batch(TEXT_SEARCH_ORDER_SQL)?;
    add_column_if_missing(
        conn,
        "raw_search_hit",
        "decrypted",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    conn.execute_batch(FULLTEXT_RUN_SQL)?;
    conn.execute_batch(FILE_THUMBNAIL_SQL)?;
    apply_perceptual(conn)?;
    conn.execute_batch(FILE_KIND_INDEX_SQL)?;
    conn.execute_batch(MESSENGER_TABLES_SQL)?;
    conn.execute_batch(MESSENGER_TAG_SQL)?;
    conn.execute_batch(MESSENGER_PICTURE_SQL)?;
    conn.execute_batch(CARVING_SQL)?;
    conn.execute_batch(FULLTEXT_NO_TEXT_SQL)?;
    add_fulltext_words_of(conn)?;
    leave_fts5(conn)?;
    add_artifact_counts(conn)?;
    add_row_counts(conn)?;
    drop_artifact_kind_index(conn)?;
    add_recipient_lists(conn)?;
    add_certificates(conn)?;
    add_artifact_heads(conn)?;
    add_timeline(conn)?;
    index_links(conn)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

/// Before the Timeline ([`add_timeline`]).
const PRE_TIMELINE_VERSION: i64 = 70;
/// v70 -> v71 (and a new case): what the Timeline keeps in the case. Its
/// events are beside it (`<case>.timeline`, `case::timeline`):
/// `timeline_source` says which rows of the case they were built from (a stamp
/// per source and family, the same in the index while it is up to date), and
/// `timeline_view` holds the chronologies the examiner saved.
const TIMELINE_SQL: &str = "
CREATE TABLE IF NOT EXISTS timeline_source (
  source_id INTEGER NOT NULL REFERENCES source(id),
  family TEXT NOT NULL,
  stamp TEXT NOT NULL,
  PRIMARY KEY (source_id, family)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS timeline_view (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  config TEXT NOT NULL,
  created_on TEXT NOT NULL,
  updated_on TEXT NOT NULL,
  deleted_on TEXT
);
";

fn add_timeline(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(TIMELINE_SQL)?;
    Ok(())
}

/// An index for each column that points at a file: SQLite looks for the rows that
/// point at each row it deletes, and reads the whole table for each when no index
/// starts with that column -- beside 280 000 messages, 17 ms a file: hours for the
/// reset of a volume of a million. A message's conversation the same: that index ends
/// with `deleted_on`, for the live messages to be counted without reading them.
const LINK_INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_file_tag_file ON file_tag(file_id);
CREATE INDEX IF NOT EXISTS idx_file_note_file ON file_note(file_id);
CREATE INDEX IF NOT EXISTS idx_mail_file_file ON mail_file(file_id);
CREATE INDEX IF NOT EXISTS idx_mail_folder_file ON mail_folder(file_id);
CREATE INDEX IF NOT EXISTS idx_messenger_account_file ON messenger_account(file_id);
CREATE INDEX IF NOT EXISTS idx_messenger_picture_file ON messenger_picture(file_id);
CREATE INDEX IF NOT EXISTS idx_messenger_message_chat
  ON messenger_message(chat_id, sent, id, deleted_on);
CREATE INDEX IF NOT EXISTS idx_messenger_message_file ON messenger_message(att_file_id)
  WHERE att_file_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messenger_message_thumb ON messenger_message(att_thumb_file_id)
  WHERE att_thumb_file_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_raw_search_hit_file ON raw_search_hit(file_id)
  WHERE file_id IS NOT NULL;
";

/// Makes the [`LINK_INDEXES_SQL`] a case lacks, at each opening: no version of the
/// schema for them, an earlier application opens the case as before.
fn index_links(conn: &Connection) -> Result<(), CaseError> {
    // Of the live messages only, it did not serve a deletion.
    let partial: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master
                        WHERE name = 'idx_messenger_message_chat' AND sql LIKE '%WHERE%')",
        [],
        |r| r.get(0),
    )?;
    if partial {
        conn.execute_batch("DROP INDEX idx_messenger_message_chat")?;
    }
    conn.execute_batch(LINK_INDEXES_SQL)?;
    Ok(())
}

/// The perceptual-hash tables and the columns their matches add to
/// `file_hash_match`.
fn apply_perceptual(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(PERCEPTUAL_SQL)?;
    add_column_if_missing(conn, "file_hash_match", "distance", "INTEGER")?;
    add_column_if_missing(conn, "file_hash_match", "orientation", "INTEGER")?;
    Ok(())
}

/// Creates `journal_entry` in the journal file if it's not already there —
/// true both for a brand-new journal file (`Case::create`) and for one a
/// pre-split case file's `journal_conn` is opening for the first time
/// (`Case::open`, right before `migrate_journal_to_its_own_file` fills it).
pub fn ensure_journal_schema(journal_conn: &Connection) -> Result<(), CaseError> {
    let has_table: bool = journal_conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'journal_entry'",
        [],
        |row| row.get::<_, i64>(0).map(|c| c > 0),
    )?;
    if !has_table {
        journal_conn.execute_batch(JOURNAL_SCHEMA_SQL)?;
    }
    Ok(())
}

/// Refuses a case file written by a newer version of the app, migrates one
/// written by any supported older version (stepping through each
/// intermediate version in turn), and refuses anything older than the
/// first supported step — rather than guessing how to read any of them.
/// Called with `conn` still in autocommit mode (before `Case`'s own
/// long-lived transaction starts), so the migrations below commit on their
/// own and can't be undone by a later "Fermer sans enregistrer".
pub fn check_version_and_migrate(
    conn: &Connection,
    journal_conn: &Connection,
) -> Result<(), CaseError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(CaseError::SchemaTooNew {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    // Migrations chain: each step brings the file up one version, so an
    // old-enough file runs several in sequence (v3 → journal split → v4 →
    // source tags → v5). Anything older than the first supported step, or
    // stranded between steps, is refused rather than guessed at.
    let mut version = version;
    if version == PRE_JOURNAL_SPLIT_VERSION {
        migrate_journal_to_its_own_file(conn, journal_conn)?;
        version = PRE_SOURCE_TAGS_VERSION;
    }
    if version == PRE_SOURCE_TAGS_VERSION {
        migrate_add_source_tags(conn)?;
        version = PRE_UI_STATE_VERSION;
    }
    if version == PRE_UI_STATE_VERSION {
        migrate_add_ui_state(conn)?;
        version = PRE_FILE_TABLE_VERSION;
    }
    if version == PRE_FILE_TABLE_VERSION {
        migrate_to_file_table(conn)?;
        version = PRE_SOURCE_DATES_VERSION;
    }
    if version == PRE_SOURCE_DATES_VERSION {
        migrate_add_source_dates(conn)?;
        version = PRE_CASE_SECRETS_VERSION;
    }
    if version == PRE_CASE_SECRETS_VERSION {
        migrate_add_case_secrets(conn)?;
        version = PRE_CASE_SECRET_RENAME_VERSION;
    }
    if version == PRE_CASE_SECRET_RENAME_VERSION {
        migrate_rename_to_case_secret(conn)?;
        version = PRE_SOURCE_HASH_VERSION;
    }
    if version == PRE_SOURCE_HASH_VERSION {
        migrate_add_source_hashes(conn)?;
        version = PRE_TAG_RECOLOR_VERSION;
    }
    if version == PRE_TAG_RECOLOR_VERSION {
        migrate_recolor_warm_tags(conn)?;
        version = PRE_USAGE_PERIOD_VERSION;
    }
    if version == PRE_USAGE_PERIOD_VERSION {
        migrate_add_usage_periods(conn)?;
        version = PRE_FILE_TYPE_VERSION;
    }
    if version == PRE_FILE_TYPE_VERSION {
        migrate_add_file_type(conn)?;
        version = PRE_FILE_TYPE_INDEX_VERSION;
    }
    if version == PRE_FILE_TYPE_INDEX_VERSION {
        migrate_add_file_type_index(conn)?;
        version = PRE_SOURCE_INDEX_VERSION;
    }
    if version == PRE_SOURCE_INDEX_VERSION {
        migrate_add_source_indexes(conn)?;
        version = PRE_FILE_HASH_VERSION;
    }
    if version == PRE_FILE_HASH_VERSION {
        migrate_add_file_hash(conn)?;
        version = PRE_SOURCE_UNLOCK_VERSION;
    }
    if version == PRE_SOURCE_UNLOCK_VERSION {
        conn.execute_batch(SOURCE_UNLOCK_TABLE_SQL)?;
        conn.pragma_update(None, "user_version", PRE_HASH_MATCH_VERSION)?;
        version = PRE_HASH_MATCH_VERSION;
    }
    if version == PRE_HASH_MATCH_VERSION {
        conn.execute_batch(HASH_MATCH_TABLE_SQL)?;
        conn.pragma_update(None, "user_version", PRE_FILE_ATTRIBUTES_VERSION)?;
        version = PRE_FILE_ATTRIBUTES_VERSION;
    }
    if version == PRE_FILE_ATTRIBUTES_VERSION {
        add_column_if_missing(conn, "file_ref", "attributes", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_FILE_TIME_BASIS_VERSION)?;
        version = PRE_FILE_TIME_BASIS_VERSION;
    }
    if version == PRE_FILE_TIME_BASIS_VERSION {
        add_column_if_missing(conn, "file_ref", "time_basis", "TEXT")?;
        // Every volume inventoried so far has neither in its rows: marked
        // unfinished, its inventory runs again by itself on the volume's
        // next display (as after an interruption -- every write is an
        // upsert, nothing attached to a file changes).
        conn.execute_batch("UPDATE volume_inventory SET finished_on = NULL")?;
        conn.pragma_update(None, "user_version", PRE_THUMBNAIL_ORIGIN_VERSION)?;
        version = PRE_THUMBNAIL_ORIGIN_VERSION;
    }
    if version == PRE_THUMBNAIL_ORIGIN_VERSION {
        conn.execute_batch(THUMBNAIL_ORIGIN_TABLE_SQL)?;
        conn.pragma_update(None, "user_version", PRE_WINDOWS_ARTIFACT_VERSION)?;
        version = PRE_WINDOWS_ARTIFACT_VERSION;
    }
    if version == PRE_WINDOWS_ARTIFACT_VERSION {
        conn.execute_batch(WINDOWS_ARTIFACT_TABLE_SQL)?;
        conn.pragma_update(None, "user_version", PRE_WINDOWS_ARTIFACT_INDEX_VERSION)?;
        version = PRE_WINDOWS_ARTIFACT_INDEX_VERSION;
    }
    if version == PRE_WINDOWS_ARTIFACT_INDEX_VERSION {
        conn.execute_batch(WINDOWS_ARTIFACT_INDEX_SQL)?;
        conn.pragma_update(None, "user_version", PRE_MAIL_VERSION)?;
        version = PRE_MAIL_VERSION;
    }
    if version == PRE_MAIL_VERSION {
        conn.execute_batch(MAIL_TABLES_SQL)?;
        conn.pragma_update(None, "user_version", PRE_TREATABLE_INDEX_VERSION)?;
        version = PRE_TREATABLE_INDEX_VERSION;
    }
    if version == PRE_TREATABLE_INDEX_VERSION {
        conn.execute_batch(TREATABLE_INDEX_SQL)?;
        conn.pragma_update(None, "user_version", PRE_MAIL_THREAD_INDEX_VERSION)?;
        version = PRE_MAIL_THREAD_INDEX_VERSION;
    }
    if version == PRE_MAIL_THREAD_INDEX_VERSION {
        conn.execute_batch(MAIL_THREAD_INDEX_SQL)?;
        conn.pragma_update(None, "user_version", PRE_ITEM_TAGS_VERSION)?;
        version = PRE_ITEM_TAGS_VERSION;
    }
    if version == PRE_ITEM_TAGS_VERSION {
        conn.execute_batch(ITEM_TAG_TABLES_SQL)?;
        conn.pragma_update(None, "user_version", PRE_ITEM_TAG_INDEX_VERSION)?;
        version = PRE_ITEM_TAG_INDEX_VERSION;
    }
    if version == PRE_ITEM_TAG_INDEX_VERSION {
        conn.execute_batch(ITEM_TAG_INDEX_SQL)?;
        conn.pragma_update(None, "user_version", PRE_MAIL_SUMMARY_INDEX_VERSION)?;
        version = PRE_MAIL_SUMMARY_INDEX_VERSION;
    }
    if version == PRE_MAIL_SUMMARY_INDEX_VERSION {
        conn.execute_batch(MAIL_SUMMARY_INDEX_SQL)?;
        conn.pragma_update(None, "user_version", PRE_FULLTEXT_VERSION)?;
        version = PRE_FULLTEXT_VERSION;
    }
    if version == PRE_FULLTEXT_VERSION {
        conn.execute_batch(FULLTEXT_TABLES_SQL)?;
        conn.pragma_update(None, "user_version", PRE_FULLTEXT_TEXT_VERSION)?;
        version = PRE_FULLTEXT_TEXT_VERSION;
    }
    if version == PRE_FULLTEXT_TEXT_VERSION {
        // Created with the column when it is a case made at v31+ from scratch.
        let has: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('fulltext_doc') WHERE name = 'text'",
            [],
            |r| r.get(0),
        )?;
        if has == 0 {
            conn.execute_batch(FULLTEXT_TEXT_SQL)?;
        }
        conn.pragma_update(None, "user_version", PRE_RAW_SEARCH_VERSION)?;
        version = PRE_RAW_SEARCH_VERSION;
    }
    if version == PRE_RAW_SEARCH_VERSION {
        conn.execute_batch(RAW_SEARCH_TABLES_SQL)?;
        conn.pragma_update(None, "user_version", PRE_TEXT_SEARCH_VERSION)?;
        version = PRE_TEXT_SEARCH_VERSION;
    }
    if version == PRE_TEXT_SEARCH_VERSION {
        conn.execute_batch(TEXT_SEARCH_TABLES_SQL)?;
        conn.pragma_update(None, "user_version", PRE_SEARCH_TAG_VERSION)?;
        version = PRE_SEARCH_TAG_VERSION;
    }
    if version == PRE_SEARCH_TAG_VERSION {
        conn.execute_batch(SEARCH_TAG_TABLE_SQL)?;
        conn.pragma_update(None, "user_version", PRE_TEXT_SEARCH_ORDER_VERSION)?;
        version = PRE_TEXT_SEARCH_ORDER_VERSION;
    }
    if version == PRE_TEXT_SEARCH_ORDER_VERSION {
        conn.execute_batch(TEXT_SEARCH_ORDER_SQL)?;
        conn.pragma_update(None, "user_version", PRE_RAW_HIT_DECRYPTED_VERSION)?;
        version = PRE_RAW_HIT_DECRYPTED_VERSION;
    }
    if version == PRE_RAW_HIT_DECRYPTED_VERSION {
        add_column_if_missing(
            conn,
            "raw_search_hit",
            "decrypted",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        conn.pragma_update(None, "user_version", PRE_FULLTEXT_RUN_VERSION)?;
        version = PRE_FULLTEXT_RUN_VERSION;
    }
    if version == PRE_FULLTEXT_RUN_VERSION {
        conn.execute_batch(FULLTEXT_RUN_SQL)?;
        conn.pragma_update(None, "user_version", PRE_SUBJECT_CLEAR_VERSION)?;
        version = PRE_SUBJECT_CLEAR_VERSION;
    }
    if version == PRE_SUBJECT_CLEAR_VERSION {
        add_column_if_missing(conn, "mail_message", "subject_clear", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_FILE_THUMBNAIL_VERSION)?;
        version = PRE_FILE_THUMBNAIL_VERSION;
    }
    if version == PRE_FILE_THUMBNAIL_VERSION {
        conn.execute_batch(FILE_THUMBNAIL_SQL)?;
        conn.pragma_update(None, "user_version", PRE_PERCEPTUAL_VERSION)?;
        version = PRE_PERCEPTUAL_VERSION;
    }
    if version == PRE_PERCEPTUAL_VERSION {
        apply_perceptual(conn)?;
        conn.pragma_update(None, "user_version", PRE_FILE_KIND_INDEX_VERSION)?;
        version = PRE_FILE_KIND_INDEX_VERSION;
    }
    if version == PRE_FILE_KIND_INDEX_VERSION {
        conn.execute_batch(FILE_KIND_INDEX_SQL)?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_VERSION)?;
        version = PRE_MESSENGER_VERSION;
    }
    if version == PRE_MESSENGER_VERSION {
        conn.execute_batch(MESSENGER_TABLES_SQL)?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_CONTACTS_VERSION)?;
        version = PRE_MESSENGER_CONTACTS_VERSION;
    }
    if version == PRE_MESSENGER_CONTACTS_VERSION {
        // A v43 file has the messenger tables as they were: the contacts and
        // the miniature's file are added to them (a no-op for a file that has
        // just got today's tables).
        conn.execute_batch(MESSENGER_TABLES_SQL)?;
        add_column_if_missing(
            conn,
            "messenger_message",
            "att_thumb_file_id",
            "INTEGER REFERENCES file_ref(id)",
        )?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_ACCOUNT_DETAILS_VERSION)?;
        version = PRE_MESSENGER_ACCOUNT_DETAILS_VERSION;
    }
    if version == PRE_MESSENGER_ACCOUNT_DETAILS_VERSION {
        add_column_if_missing(conn, "messenger_account", "details", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_TAG_VERSION)?;
        version = PRE_MESSENGER_TAG_VERSION;
    }
    if version == PRE_MESSENGER_TAG_VERSION {
        conn.execute_batch(MESSENGER_TAG_SQL)?;
        conn.pragma_update(None, "user_version", PRE_FULLTEXT_MESSENGER_VERSION)?;
        version = PRE_FULLTEXT_MESSENGER_VERSION;
    }
    if version == PRE_FULLTEXT_MESSENGER_VERSION {
        widen_document_kinds(conn)?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_ATTACHMENT_KEY_VERSION)?;
        version = PRE_MESSENGER_ATTACHMENT_KEY_VERSION;
    }
    if version == PRE_MESSENGER_ATTACHMENT_KEY_VERSION {
        add_column_if_missing(conn, "messenger_message", "att_key", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_REPLIES_VERSION)?;
        version = PRE_MESSENGER_REPLIES_VERSION;
    }
    if version == PRE_MESSENGER_REPLIES_VERSION {
        add_column_if_missing(conn, "messenger_message", "quote", "TEXT")?;
        add_column_if_missing(conn, "messenger_message", "reactions", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_EDITS_VERSION)?;
        version = PRE_MESSENGER_EDITS_VERSION;
    }
    if version == PRE_MESSENGER_EDITS_VERSION {
        add_column_if_missing(conn, "messenger_message", "edits", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_RECEIPTS_VERSION)?;
        version = PRE_MESSENGER_RECEIPTS_VERSION;
    }
    if version == PRE_MESSENGER_RECEIPTS_VERSION {
        add_column_if_missing(conn, "messenger_message", "receipts", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_FORWARDED_VERSION)?;
        version = PRE_MESSENGER_FORWARDED_VERSION;
    }
    if version == PRE_MESSENGER_FORWARDED_VERSION {
        add_column_if_missing(conn, "messenger_message", "forwarded", "INTEGER")?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_PICTURE_VERSION)?;
        version = PRE_MESSENGER_PICTURE_VERSION;
    }
    if version == PRE_MESSENGER_PICTURE_VERSION {
        conn.execute_batch(MESSENGER_PICTURE_SQL)?;
        conn.pragma_update(None, "user_version", PRE_MESSENGER_THUMB_DATA_VERSION)?;
        version = PRE_MESSENGER_THUMB_DATA_VERSION;
    }
    if version == PRE_MESSENGER_THUMB_DATA_VERSION {
        add_column_if_missing(conn, "messenger_message", "att_thumb_data", "BLOB")?;
        conn.pragma_update(None, "user_version", PRE_CARVING_VERSION)?;
        version = PRE_CARVING_VERSION;
    }
    if version == PRE_CARVING_VERSION {
        conn.execute_batch(CARVING_SQL)?;
        conn.pragma_update(None, "user_version", PRE_ORPHANS_RENAME_VERSION)?;
        version = PRE_ORPHANS_RENAME_VERSION;
    }
    if version == PRE_ORPHANS_RENAME_VERSION {
        rename_orphans(conn)?;
        conn.pragma_update(None, "user_version", PRE_FULLTEXT_NO_TEXT_VERSION)?;
        version = PRE_FULLTEXT_NO_TEXT_VERSION;
    }
    if version == PRE_FULLTEXT_NO_TEXT_VERSION {
        conn.execute_batch(FULLTEXT_NO_TEXT_SQL)?;
        conn.pragma_update(None, "user_version", PRE_FULLTEXT_NO_TEXT_OCR_VERSION)?;
        version = PRE_FULLTEXT_NO_TEXT_OCR_VERSION;
    }
    if version == PRE_FULLTEXT_NO_TEXT_OCR_VERSION {
        add_column_if_missing(
            conn,
            "fulltext_no_text",
            "ocr",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        conn.pragma_update(None, "user_version", PRE_CONTACT_LAST_SEEN_VERSION)?;
        version = PRE_CONTACT_LAST_SEEN_VERSION;
    }
    if version == PRE_CONTACT_LAST_SEEN_VERSION {
        add_column_if_missing(conn, "messenger_contact", "last_seen", "TEXT")?;
        conn.pragma_update(None, "user_version", PRE_UNREACHABLE_PATHS_VERSION)?;
        version = PRE_UNREACHABLE_PATHS_VERSION;
    }
    if version == PRE_UNREACHABLE_PATHS_VERSION {
        file_unreachable_rows_under_their_folder(conn)?;
        conn.pragma_update(None, "user_version", PRE_KEYFILE_SECRET_VERSION)?;
        version = PRE_KEYFILE_SECRET_VERSION;
    }
    if version == PRE_KEYFILE_SECRET_VERSION {
        widen_secret_kinds(conn)?;
        conn.pragma_update(None, "user_version", PRE_SAME_CONTENT_VERSION)?;
        version = PRE_SAME_CONTENT_VERSION;
    }
    if version == PRE_SAME_CONTENT_VERSION {
        add_fulltext_words_of(conn)?;
        conn.pragma_update(None, "user_version", PRE_TANTIVY_VERSION)?;
        version = PRE_TANTIVY_VERSION;
    }
    if version == PRE_TANTIVY_VERSION {
        leave_fts5(conn)?;
        conn.pragma_update(None, "user_version", PRE_ARTIFACT_COUNT_VERSION)?;
        version = PRE_ARTIFACT_COUNT_VERSION;
    }
    if version == PRE_ARTIFACT_COUNT_VERSION {
        add_artifact_counts(conn)?;
        conn.pragma_update(None, "user_version", PRE_ROW_COUNT_VERSION)?;
        version = PRE_ROW_COUNT_VERSION;
    }
    if version == PRE_ROW_COUNT_VERSION {
        add_row_counts(conn)?;
        conn.pragma_update(None, "user_version", PRE_DROP_ARTIFACT_KIND_INDEX_VERSION)?;
        version = PRE_DROP_ARTIFACT_KIND_INDEX_VERSION;
    }
    if version == PRE_DROP_ARTIFACT_KIND_INDEX_VERSION {
        drop_artifact_kind_index(conn)?;
        conn.pragma_update(None, "user_version", PRE_PACKED_FILE_REF_VERSION)?;
        version = PRE_PACKED_FILE_REF_VERSION;
    }
    if version == PRE_PACKED_FILE_REF_VERSION {
        pack_file_ref(conn)?;
        version = PRE_RECIPIENT_LIST_VERSION;
    }
    if version == PRE_RECIPIENT_LIST_VERSION {
        add_recipient_lists(conn)?;
        conn.pragma_update(None, "user_version", PRE_CERTIFICATE_VERSION)?;
        version = PRE_CERTIFICATE_VERSION;
    }
    if version == PRE_CERTIFICATE_VERSION {
        add_certificates(conn)?;
        conn.pragma_update(None, "user_version", PRE_ARTIFACT_HEAD_VERSION)?;
        version = PRE_ARTIFACT_HEAD_VERSION;
    }
    if version == PRE_ARTIFACT_HEAD_VERSION {
        add_artifact_heads(conn)?;
        conn.pragma_update(None, "user_version", PRE_TIMELINE_VERSION)?;
        version = PRE_TIMELINE_VERSION;
    }
    if version == PRE_TIMELINE_VERSION {
        add_timeline(conn)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        version = SCHEMA_VERSION;
    }
    if version != SCHEMA_VERSION {
        return Err(CaseError::SchemaTooOld {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    index_links(conn)?;
    drop_results_of_compressed_ntfs_files(conn)?;
    list_phone_zips_again(conn)?;
    Ok(())
}

/// Marks the inventory of a Cellebrite ZIP unfinished when this reader is not the one that made it
/// (`file_refs::finish_inventory` says which it made): its files had the dates of the ZIP's entries -- an
/// iPhone's are last accesses, an Android's lacked theirs (`filesystem::archive::clbx`). It runs again by itself
/// on the volume's next display (every write is an upsert, nothing attached to a file changes). No schema
/// version, so a case stays open to the previous build.
fn list_phone_zips_again(conn: &Connection) -> Result<(), CaseError> {
    // `:` is what follows `9`: a folder `filesystem<N>`, or something in one.
    let mut stale = conn.prepare(
        "UPDATE volume_inventory SET finished_on = NULL
         WHERE finished_on IS NOT NULL AND NOT EXISTS (
           SELECT 1 FROM case_field WHERE name = 'inventory_read:' || volume_inventory.source_id
             AND value = volume_inventory.finished_on)
         AND (EXISTS (SELECT 1 FROM file_ref WHERE source_id = volume_inventory.source_id
                AND address = 'zip:d:Dump')
           OR EXISTS (SELECT 1 FROM file_ref WHERE source_id = volume_inventory.source_id
                AND address > 'zip:d:filesystem' AND address < 'zip:d:filesystem:'))
         RETURNING source_id",
    )?;
    let sources = stale.query_map([], |r| r.get(0))?;
    for source in sources.collect::<Result<Vec<i64>, _>>()? {
        super::timeline::build::changed(conn, source, super::timeline::Family::File)?;
    }
    Ok(())
}

/// The case field that says [`drop_results_of_compressed_ntfs_files`] has run.
const NTFS_COMPRESSED_FIELD: &str = "ntfs_compressed_results_dropped";

/// v59 -> v60: the entries the inventory found outside the live tree (a
/// deleted file, a recovered orphan) were stored with the module's own hint
/// (`/name`, `inode N`) for a path, whatever folder they were filed under: an
/// orphan then read as a file of the root, beside the live ones. Each now
/// takes its folder's path, as the inventory writes it -- an orphan's below
/// `/[orphans]`. Only a row whose path is such a hint and whose folder is not
/// the root changes; the walk up is depth-bounded.
fn file_unreachable_rows_under_their_folder(conn: &Connection) -> Result<(), CaseError> {
    let hint = |name: &str, path: &str| path == format!("/{name}") || path.starts_with("inode ");
    let ids: Vec<i64> = conn
        .prepare(
            "SELECT c.id FROM file_ref c JOIN file_ref p ON p.id = c.parent_file_id
             WHERE (c.path = '/' || c.name OR c.path LIKE 'inode %') AND p.path <> '/'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    if ids.is_empty() {
        return Ok(());
    }
    conn.execute_batch("SAVEPOINT unreachable_paths")?;
    let result = (|| -> Result<(), CaseError> {
        let mut row = conn.prepare(
            "SELECT COALESCE(name, ''), COALESCE(path, ''), parent_file_id FROM file_ref WHERE id = ?1",
        )?;
        let mut update = conn.prepare("UPDATE file_ref SET path = ?2 WHERE id = ?1")?;
        let mut done: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
        for id in ids {
            // Up to the first folder whose path is right (or already fixed).
            let mut chain: Vec<(i64, String, String)> = Vec::new();
            let mut cur = id;
            let mut base = loop {
                if let Some(p) = done.get(&cur) {
                    break p.clone();
                }
                let (name, path, parent): (String, String, Option<i64>) =
                    row.query_row([cur], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                match parent {
                    Some(p) if hint(&name, &path) && chain.len() < 256 => {
                        chain.push((cur, name, path));
                        cur = p;
                    }
                    _ => break path,
                }
            };
            for (id, name, old) in chain.into_iter().rev() {
                base = if base == "/" {
                    format!("/{name}")
                } else {
                    format!("{base}/{name}")
                };
                if base != old {
                    update.execute(rusqlite::params![id, base])?;
                }
                done.insert(id, base.clone());
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(conn.execute_batch("RELEASE unreachable_paths")?),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK TO unreachable_paths; RELEASE unreachable_paths");
            Err(e)
        }
    }
}

/// Until 2026-11-09 a compressed NTFS file smaller than a cluster -- and the
/// short tail of any compressed file -- was read as its stored LZNT1 bytes
/// (`filesystem::ntfs::stream`): what was computed from those bytes is wrong.
/// Drops, once per case, the digests, types, hash-base matches, perceptual
/// hashes, miniatures and content-index documents of every compressed NTFS file
/// (and of what its content holds: an archive's entries, a stream) so the
/// treatments make them again on their next run, and the content index of the
/// sources concerned is reported stale. A superseded result is not history worth
/// keeping (a re-run deletes what it replaces); no schema version, so a case
/// stays open to the previous build. Returns how many files were affected.
pub fn drop_results_of_compressed_ntfs_files(conn: &Connection) -> Result<usize, CaseError> {
    let done: Option<String> = conn
        .query_row(
            "SELECT value FROM case_field WHERE name = ?1",
            [NTFS_COMPRESSED_FIELD],
            |r| r.get(0),
        )
        .ok();
    if done.is_some() {
        return Ok(0);
    }
    conn.execute_batch(
        "SAVEPOINT ntfs_compressed;
         CREATE TEMP TABLE IF NOT EXISTS stale_file (id INTEGER PRIMARY KEY);
         DELETE FROM stale_file;",
    )?;
    let run = (|| -> Result<usize, CaseError> {
        let parents: Vec<(i64, i64, String)> = {
            let mut stmt = conn.prepare(
                "SELECT id, source_id, address FROM file_ref
                 WHERE address LIKE 'ntfs:%' AND is_dir = 0 AND attributes LIKE '%compressed%'",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        for (id, source_id, address) in &parents {
            conn.execute("INSERT OR IGNORE INTO stale_file VALUES (?1)", [id])?;
            // What its content holds is composed on its address: `!` (an
            // archive's entry, an embedded element) and `:` (a named stream).
            for (open, close) in [("!", "\""), (":", ";")] {
                conn.execute(
                    "INSERT OR IGNORE INTO stale_file
                     SELECT id FROM file_ref WHERE source_id = ?1 AND address >= ?2 AND address < ?3",
                    rusqlite::params![
                        source_id,
                        format!("{address}{open}"),
                        format!("{address}{close}")
                    ],
                )?;
            }
        }
        let count = conn.query_row("SELECT COUNT(*) FROM stale_file", [], |r| {
            r.get::<_, i64>(0)
        })? as usize;
        if count > 0 {
            conn.execute_batch(
                "DELETE FROM file_hash WHERE file_id IN stale_file;
                 DELETE FROM file_type WHERE file_id IN stale_file;
                 DELETE FROM file_hash_match WHERE file_id IN stale_file;
                 DELETE FROM file_perceptual WHERE file_id IN stale_file;
                 DELETE FROM file_perceptual_state WHERE file_id IN stale_file;
                 DELETE FROM file_thumbnail WHERE file_id IN stale_file;
                 DELETE FROM fulltext_doc WHERE words_of IN
                   (SELECT id FROM fulltext_doc WHERE kind = 'file' AND file_id IN stale_file);
                 DELETE FROM fulltext_doc WHERE kind = 'file' AND file_id IN stale_file;
                 DELETE FROM fulltext_run WHERE kind = 'file' AND source_id IN
                   (SELECT DISTINCT source_id FROM file_ref WHERE id IN stale_file);",
            )?;
        }
        conn.execute(
            "INSERT OR REPLACE INTO case_field (name, value) VALUES (?1, ?2)",
            rusqlite::params![NTFS_COMPRESSED_FIELD, count.to_string()],
        )?;
        Ok(count)
    })();
    match run {
        Ok(n) => {
            conn.execute_batch("DROP TABLE IF EXISTS stale_file; RELEASE ntfs_compressed;")?;
            Ok(n)
        }
        Err(e) => {
            let _ = conn.execute_batch(
                "ROLLBACK TO ntfs_compressed; RELEASE ntfs_compressed; DROP TABLE IF EXISTS stale_file;",
            );
            Err(e)
        }
    }
}

/// Rebuilds the [`KIND_TABLES`] whose `CHECK` doesn't name `messenger`, from
/// their own definition with the kind added: create the new table, copy every
/// row (same columns, same ids -- `fulltext`'s rows are keyed by
/// `fulltext_doc.id`), drop the old, rename, then the indexes again. A table
/// that already accepts it (a file that has just got today's tables) is left
/// as it is.
fn widen_document_kinds(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let rebuilt = (|| -> Result<(), CaseError> {
        conn.execute_batch("BEGIN;")?;
        for table in KIND_TABLES {
            let sql: String = conn.query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            )?;
            if sql.contains("'messenger'") {
                continue;
            }
            let widened = create_table_named(
                &sql.replacen("'artifact')", "'artifact', 'messenger')", 1),
                &format!("{table}_v47"),
            )
            .ok_or_else(|| {
                CaseError::Io(std::io::Error::other(format!("{table}: no table to widen")))
            })?;
            conn.execute_batch(&format!(
                "{widened};
                 INSERT INTO {table}_v47 SELECT * FROM {table};
                 DROP TABLE {table};
                 ALTER TABLE {table}_v47 RENAME TO {table};"
            ))?;
        }
        // The indexes went with the dropped tables.
        conn.execute_batch(TEXT_SEARCH_TABLES_SQL)?;
        conn.execute_batch(TEXT_SEARCH_ORDER_SQL)?;
        conn.execute_batch(FULLTEXT_TABLES_SQL)?;
        conn.execute_batch("COMMIT;")?;
        Ok(())
    })();
    if rebuilt.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    rebuilt
}

/// v60 -> v61: `case_secret`'s `CHECK` on the kind takes `'keyfile'` (a LUKS key
/// file, `crypttab`'s): the table rebuilt with its rows and ids (`source_unlock`
/// points at them), as [`widen_document_kinds`] does. A table that already takes it
/// is left as it is.
/// `sql` (a table's `CREATE TABLE`, as `sqlite_master` keeps it) creating
/// `name` instead: everything from the column list on, under a header of its
/// own -- never a search for the old name, which SQLite keeps quoted
/// (`"case_secret"`) once the table was renamed (a rebuild ends with a
/// rename). `None`: not a `CREATE TABLE` with a column list.
fn create_table_named(sql: &str, name: &str) -> Option<String> {
    let columns = sql.find('(')?;
    sql.trim_start()
        .to_ascii_uppercase()
        .starts_with("CREATE TABLE")
        .then(|| format!("CREATE TABLE {name} {}", &sql[columns..]))
}

fn widen_secret_kinds(conn: &Connection) -> Result<(), CaseError> {
    let sql: String = conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'case_secret'",
        [],
        |r| r.get(0),
    )?;
    if sql.contains("'keyfile'") {
        return Ok(());
    }
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let rebuilt = (|| -> Result<(), CaseError> {
        let widened = create_table_named(
            &sql.replacen("'bek')", "'bek', 'keyfile')", 1),
            "case_secret_v61",
        )
        .ok_or_else(|| CaseError::Io(std::io::Error::other("case_secret: no table to widen")))?;
        conn.execute_batch(&format!(
            "BEGIN;
             {widened};
             INSERT INTO case_secret_v61 SELECT * FROM case_secret;
             DROP TABLE case_secret;
             ALTER TABLE case_secret_v61 RENAME TO case_secret;
             COMMIT;"
        ))?;
        Ok(())
    })();
    if rebuilt.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    rebuilt
}

/// `ALTER TABLE .. ADD COLUMN` unless `table` has it already: a file
/// migrated from before v7 got today's `file_ref`, columns included, from
/// `migrate_to_file_table`.
fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    kind: &str,
) -> Result<(), CaseError> {
    let has: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        [table, column],
        |row| row.get(0),
    )?;
    if !has {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
    }
    Ok(())
}

/// One-time upgrade from [`PRE_SOURCE_TAGS_VERSION`]: adds `source_tag` and
/// `source_note` (§6.1, §6.5). Purely additive — no existing row is
/// touched, so nothing to preserve or copy, unlike the journal split. The
/// `IF NOT EXISTS` guards keep it a no-op if a partially-migrated file is
/// reopened.
fn migrate_add_source_tags(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS source_tag (
           tag_id     INTEGER NOT NULL REFERENCES tag(id),
           source_id  INTEGER NOT NULL REFERENCES source(id),
           tagged_on  TEXT NOT NULL,
           deleted_on TEXT,
           PRIMARY KEY (tag_id, source_id)
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS source_note (
           id         INTEGER PRIMARY KEY,
           source_id  INTEGER NOT NULL REFERENCES source(id),
           body       TEXT NOT NULL,
           created_on TEXT NOT NULL,
           deleted_on TEXT
         );",
    )?;
    // Stamps its own fixed step, not the crate's current `SCHEMA_VERSION`
    // constant -- this migration runs as one step in a chain, and a later
    // step landing on a version this old file never actually reached would
    // leave it inconsistent (tables claimed present that aren't) if the
    // chain were ever interrupted between steps.
    conn.pragma_update(None, "user_version", PRE_UI_STATE_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_UI_STATE_VERSION`]: adds `ui_state` (left
/// panel navigation restored on the next case reopen — see `case::ui_state`
/// module doc). Purely additive, same shape as `migrate_add_source_tags`.
fn migrate_add_ui_state(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ui_state (
           key   TEXT PRIMARY KEY,
           value TEXT NOT NULL
         );",
    )?;
    conn.pragma_update(None, "user_version", PRE_FILE_TABLE_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_FILE_TABLE_VERSION`]: rebuilds `file_ref`
/// as the full file table (see [`FILE_REF_TABLE_SQL`]) -- SQLite can't drop
/// the old `UNIQUE (source_id, path)` in place. Every existing row keeps
/// its `id` (`file_tag`, `file_note` and `hit.file_id` point at it), its
/// path, node id and size; `address` stays NULL until the volume's
/// inventory re-attaches it to its exact entry (`file_refs::upsert_files`),
/// `name` is the path's last segment.
///
/// SQLite's own procedure for rebuilding a table others reference: with
/// foreign keys enforced (they are, see [`JOURNAL_SCHEMA_SQL`]'s note),
/// renaming `file_ref` away would rewrite those tables' `REFERENCES` to the
/// old name about to be dropped, and dropping it would try to cascade. So:
/// foreign keys off (only effective outside a transaction), build the new
/// table under a temporary name, copy, drop the old one, rename the new one
/// into place -- all in one transaction -- then foreign keys back on.
fn migrate_to_file_table(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let migrated = (|| -> Result<(), CaseError> {
        conn.execute_batch("BEGIN;")?;
        conn.execute_batch(&FILE_REF_V7_TABLE_SQL.replacen(
            "CREATE TABLE file_ref (",
            "CREATE TABLE file_ref_v7 (",
            1,
        ))?;
        conn.execute_batch(
            "INSERT INTO file_ref_v7 (id, source_id, name, path, fs_node_id, size_bytes, deleted_on)
             SELECT id, source_id,
                    replace(path, rtrim(path, replace(path, '/', '')), ''),
                    path, fs_node_id, size_bytes, deleted_on
             FROM file_ref;
             DROP TABLE file_ref;
             ALTER TABLE file_ref_v7 RENAME TO file_ref;",
        )?;
        conn.execute_batch(FILE_TABLE_EXTRAS_SQL)?;
        conn.pragma_update(None, "user_version", PRE_SOURCE_DATES_VERSION)?;
        conn.execute_batch("COMMIT;")?;
        Ok(())
    })();
    if migrated.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    migrated
}

/// One-time upgrade from [`PRE_SOURCE_DATES_VERSION`]: adds
/// `created_on`/`modified_on`/`accessed_on` to `source` (§5.1 — a folder/file
/// added via "Ajouter un dossier…" carries its own host filesystem
/// timestamps from here on, the same way `size_bytes` already does for a
/// file). Purely additive, same shape as `migrate_add_source_tags`; an
/// already-recorded source simply keeps these `NULL` until re-added or
/// re-walked.
/// Unlike `migrate_add_source_tags`'s `CREATE TABLE IF NOT EXISTS` (which
/// is idempotent, so a half-applied run is simply re-runnable), SQLite has
/// no `ADD COLUMN IF NOT EXISTS`: a failure after the first `ALTER` would
/// leave one column added, `user_version` un-bumped, and every later
/// attempt failing on "duplicate column name" -- a case already hit by the
/// migration-simulation tests. The explicit transaction (same shape as
/// `migrate_to_file_table`) makes the three `ALTER`s all-or-nothing, so a
/// retry always starts from a clean v7 file.
fn migrate_add_source_dates(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch("BEGIN;")?;
    let migrated = (|| -> Result<(), CaseError> {
        conn.execute_batch(
            "ALTER TABLE source ADD COLUMN created_on INTEGER;
             ALTER TABLE source ADD COLUMN modified_on INTEGER;
             ALTER TABLE source ADD COLUMN accessed_on INTEGER;",
        )?;
        conn.pragma_update(None, "user_version", PRE_CASE_SECRETS_VERSION)?;
        conn.execute_batch("COMMIT;")?;
        Ok(())
    })();
    if migrated.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    migrated
}

/// One-time upgrade from [`PRE_CASE_SECRETS_VERSION`]: adds `case_secret`
/// (§17 — the case-wide secrets trousseau; see `case::secrets`). Purely
/// additive, same shape as `migrate_add_source_tags`.
fn migrate_add_case_secrets(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS case_secret (
           id          INTEGER PRIMARY KEY,
           kind        TEXT NOT NULL CHECK (kind IN ('password', 'recovery_key', 'bek', 'keyfile')),
           label       TEXT NOT NULL,
           secret_data BLOB NOT NULL,
           created_on  TEXT NOT NULL,
           deleted_on  TEXT
         );",
    )?;
    conn.pragma_update(None, "user_version", PRE_CASE_SECRET_RENAME_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_CASE_SECRET_RENAME_VERSION`]: a case that
/// already ran [`migrate_add_case_secrets`] before this table was renamed
/// (still has `bitlocker_secret`, caught live reopening one such case
/// during development) gets it renamed in place; a case that never had
/// either (jumping here straight from an older version, or a fresh
/// `Case::create` whose `SCHEMA_SQL` already names it `case_secret`) gets
/// it created fresh instead -- both converge on the same `case_secret`.
fn migrate_rename_to_case_secret(conn: &Connection) -> Result<(), CaseError> {
    let has_old_table = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'bitlocker_secret'",
            [],
            |_| Ok(()),
        )
        .is_ok();
    if has_old_table {
        conn.execute_batch("ALTER TABLE bitlocker_secret RENAME TO case_secret;")?;
    } else {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS case_secret (
               id          INTEGER PRIMARY KEY,
               kind        TEXT NOT NULL CHECK (kind IN ('password', 'recovery_key', 'bek', 'keyfile')),
               label       TEXT NOT NULL,
               secret_data BLOB NOT NULL,
               created_on  TEXT NOT NULL,
               deleted_on  TEXT
             );",
        )?;
    }
    conn.pragma_update(None, "user_version", PRE_SOURCE_HASH_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_SOURCE_HASH_VERSION`]: adds `source_hash`.
/// Purely additive, same shape as `migrate_add_source_tags`.
fn migrate_add_source_hashes(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS source_hash (
           id          INTEGER PRIMARY KEY,
           source_id   INTEGER NOT NULL REFERENCES source(id),
           algorithm   TEXT NOT NULL,
           digest_hex  TEXT NOT NULL,
           computed_on TEXT NOT NULL,
           deleted_on  TEXT
         );",
    )?;
    conn.pragma_update(None, "user_version", PRE_TAG_RECOLOR_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_TAG_RECOLOR_VERSION`]: the tag palette's
/// orange (`#bc4c00`) and amber (`#9a6700`) became `#ff7a00` and `#ffc800`
/// (`ui/src/utils/tags.ts`); a tag still carrying an old value follows. Only
/// those two exact values move -- any other colour is left alone.
fn migrate_recolor_warm_tags(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(
        "UPDATE tag SET color = '#ff7a00' WHERE color = '#bc4c00';
         UPDATE tag SET color = '#ffc800' WHERE color = '#9a6700';",
    )?;
    conn.pragma_update(None, "user_version", PRE_USAGE_PERIOD_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_USAGE_PERIOD_VERSION`]: adds
/// `volume_usage_period`. Purely additive, same shape as
/// `migrate_add_source_hashes`.
fn migrate_add_usage_periods(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(USAGE_PERIOD_TABLE_SQL)?;
    conn.pragma_update(None, "user_version", PRE_FILE_TYPE_VERSION)?;
    Ok(())
}

/// A volume's usage period, one row per computation (the previous one is
/// soft-deleted, see `case::usage_periods`).
const USAGE_PERIOD_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS volume_usage_period (
  id          INTEGER PRIMARY KEY,
  source_id   INTEGER NOT NULL REFERENCES source(id),
  period_json TEXT NOT NULL,
  origin      TEXT NOT NULL,
  computed_on TEXT NOT NULL,
  deleted_on  TEXT
);";

/// One-time upgrade from [`PRE_FILE_TYPE_VERSION`]: adds `file_type`, the
/// file-type-identification treatment's own result table (`case::
/// file_types`) -- same recompute-by-soft-delete-and-insert shape as
/// `source_hash`/`volume_usage_period` above.
fn migrate_add_file_type(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(FILE_TYPE_TABLE_SQL)?;
    conn.pragma_update(None, "user_version", PRE_FILE_TYPE_INDEX_VERSION)?;
    Ok(())
}

const FILE_TYPE_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS file_type (
  id          INTEGER PRIMARY KEY,
  file_id     INTEGER NOT NULL REFERENCES file_ref(id),
  label       TEXT NOT NULL,
  category    TEXT NOT NULL,
  status      TEXT NOT NULL,
  computed_on TEXT NOT NULL,
  deleted_on  TEXT
);";

/// One-time upgrade from [`PRE_FILE_TYPE_INDEX_VERSION`]: adds the index
/// [`migrate_add_file_type`] itself should have shipped with from the
/// start. Without it, `case::file_types::store_type`'s own `UPDATE ...
/// WHERE file_id = ?` (called once per file of the identification
/// treatment) has no way to find that row but a full table scan — cheap
/// while the table is small, but the table grows by exactly one row per
/// call, so total treatment time is quadratic in the file count. Caught
/// live (2026-09-29) on a real, large NTFS case: the
/// treatment's own worker threads finished (progress showed 100%, since it
/// tracks *processing*, not the writer thread's own backlog) while the
/// single writer thread was still grinding through its last, by-far-most-
/// expensive rows, pegging a core indefinitely. A dedicated step (not
/// folded into `migrate_add_file_type`, which already shipped) so a case
/// that already migrated to that version still picks up the fix.
fn migrate_add_file_type_index(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch("CREATE INDEX IF NOT EXISTS idx_file_type_file ON file_type(file_id);")?;
    conn.pragma_update(None, "user_version", PRE_SOURCE_INDEX_VERSION)?;
    Ok(())
}

/// The `source` lookups by location (`sources::find_id`: every reopen, every
/// dedup, relocation checks) had no index -- ~2 ms a lookup at 50 000 rows,
/// which "Ajouter un dossier" reaches easily (one row per file). Additive.
const SOURCE_INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_source_origin ON source(origin_path);
CREATE INDEX IF NOT EXISTS idx_source_device ON source(device_id);
CREATE INDEX IF NOT EXISTS idx_source_volume ON source(volume_uuid);
CREATE INDEX IF NOT EXISTS idx_source_parent ON source(parent_source_id);
";

fn migrate_add_source_indexes(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(SOURCE_INDEXES_SQL)?;
    conn.pragma_update(None, "user_version", PRE_FILE_HASH_VERSION)?;
    Ok(())
}

/// One row per (file, algorithm) digest -- the algorithm is stored with
/// every value, never implied by a column position or a setting, so a
/// digest can never be shown under another algorithm's name after the
/// "Hash 1"/"Hash 2" settings change. Additive.
const FILE_HASH_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS file_hash (
  id          INTEGER PRIMARY KEY,
  file_id     INTEGER NOT NULL REFERENCES file_ref(id),
  algorithm   TEXT NOT NULL,
  digest      TEXT NOT NULL,
  computed_on TEXT NOT NULL,
  deleted_on  TEXT
);
CREATE INDEX IF NOT EXISTS idx_file_hash_file ON file_hash(file_id, algorithm);
";

fn migrate_add_file_hash(conn: &Connection) -> Result<(), CaseError> {
    conn.execute_batch(FILE_HASH_TABLE_SQL)?;
    conn.pragma_update(None, "user_version", PRE_SOURCE_UNLOCK_VERSION)?;
    Ok(())
}

/// One-time upgrade from [`PRE_JOURNAL_SPLIT_VERSION`]: copies every
/// existing row out of the main file's `journal_entry` (if the table is
/// even there — a case created and closed without ever logging one won't
/// have it) into the journal file, drops it from the main file, then bumps
/// the main file's version to [`PRE_SOURCE_TAGS_VERSION`] (the next
/// migration step continues from there). History is preserved either way;
/// only where it lives changes.
fn migrate_journal_to_its_own_file(
    conn: &Connection,
    journal_conn: &Connection,
) -> Result<(), CaseError> {
    let has_old_table: bool = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'journal_entry'",
        [],
        |row| row.get::<_, i64>(0).map(|c| c > 0),
    )?;
    if has_old_table {
        let mut stmt = conn.prepare(
            "SELECT logged_on, level, event, source_id, run_id, fields \
             FROM journal_entry ORDER BY id",
        )?;
        type Row = (String, String, String, Option<i64>, Option<i64>, String);
        let rows: Vec<Row> = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        // Copied once: all of it in one transaction of the journal, and not
        // again when a stop after that copy (before the old table was
        // dropped) runs this step a second time -- its last row already
        // there says so.
        let copied = match rows.last() {
            Some((logged_on, level, event, source_id, run_id, fields)) => journal_conn.query_row(
                "SELECT count(*) FROM journal_entry WHERE logged_on = ?1 AND level = ?2 \
                 AND event = ?3 AND source_id IS ?4 AND run_id IS ?5 AND fields = ?6",
                rusqlite::params![logged_on, level, event, source_id, run_id, fields],
                |r| r.get::<_, i64>(0).map(|n| n > 0),
            )?,
            None => true,
        };
        if !copied {
            journal_conn.execute_batch("SAVEPOINT journal_split")?;
            let copy = || -> Result<(), CaseError> {
                for (logged_on, level, event, source_id, run_id, fields) in &rows {
                    journal_conn.execute(
                        "INSERT INTO journal_entry (logged_on, level, event, source_id, run_id, fields) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        rusqlite::params![logged_on, level, event, source_id, run_id, fields],
                    )?;
                }
                Ok(())
            };
            match copy() {
                Ok(()) => journal_conn.execute_batch("RELEASE journal_split")?,
                Err(e) => {
                    let _ = journal_conn
                        .execute_batch("ROLLBACK TO journal_split; RELEASE journal_split");
                    return Err(e);
                }
            }
        }
        drop(stmt);
        conn.execute_batch(
            "DROP INDEX IF EXISTS idx_journal_logged_on; DROP TABLE journal_entry;",
        )?;
    }
    // Just this one step's target -- `check_version_and_migrate` chains the
    // next step (source tags) from here, which bumps to `SCHEMA_VERSION`.
    conn.pragma_update(None, "user_version", PRE_SOURCE_TAGS_VERSION)?;
    Ok(())
}

#[cfg(test)]
mod orphans_rename_tests {
    use super::*;

    #[test]
    fn an_index_finds_what_points_at_a_file_or_a_conversation() {
        let (conn, journal) = (
            Connection::open_in_memory().unwrap(),
            Connection::open_in_memory().unwrap(),
        );
        apply(&conn).unwrap();
        // As an earlier version left the case.
        conn.execute_batch(
            "DROP INDEX idx_messenger_message_chat; DROP INDEX idx_file_tag_file;
             CREATE INDEX idx_messenger_message_chat ON messenger_message(chat_id, sent, id)
               WHERE deleted_on IS NULL",
        )
        .unwrap();
        check_version_and_migrate(&conn, &journal).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT m.name, f.\"from\" FROM sqlite_master m, pragma_foreign_key_list(m.name) f
                 WHERE m.type = 'table' AND f.\"table\" IN ('file_ref', 'messenger_chat')",
            )
            .unwrap();
        let links: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(links.len() > 20, "{links:?}");
        for (table, column) in links {
            let sql = format!("EXPLAIN QUERY PLAN SELECT 1 FROM {table} WHERE {column} = ?1");
            let plan: String = conn.query_row(&sql, [1], |r| r.get(3)).unwrap();
            assert!(plan.starts_with("SEARCH"), "{table}.{column}: {plan}");
        }
    }

    /// The bucket of orphans and everything under it takes the new name; a
    /// folder that merely starts alike, or the same name deeper, stays.
    #[test]
    fn the_orphans_bucket_is_renamed_in_the_paths() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE file_ref (name TEXT, path TEXT);")
            .unwrap();
        for (name, path) in [
            ("$OrphanFiles", "/$OrphanFiles"),
            ("a.txt", "/$OrphanFiles/a.txt"),
            ("d", "/$OrphanFiles/d"),
            ("$OrphanFilesX", "/$OrphanFilesX"),
            ("$OrphanFiles", "/dir/$OrphanFiles"),
        ] {
            conn.execute("INSERT INTO file_ref VALUES (?1, ?2)", [name, path])
                .unwrap();
        }
        conn.execute_batch(ORPHANS_RENAME_SQL).unwrap();
        let rows: Vec<(String, String)> = conn
            .prepare("SELECT name, path FROM file_ref")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let paths: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/[orphans]",
                "/[orphans]/a.txt",
                "/[orphans]/d",
                "/$OrphanFilesX",
                "/dir/$OrphanFiles"
            ]
        );
        assert_eq!(rows[0].0, "[orphans]");
    }
}

#[cfg(test)]
mod secret_kinds_tests {
    use super::*;

    /// A case from before key files: its secrets kept with their ids, and a key
    /// file accepted afterwards; done twice, nothing changes.
    #[test]
    fn the_secrets_table_takes_key_files() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE case_secret (
               id          INTEGER PRIMARY KEY,
               kind        TEXT NOT NULL CHECK (kind IN ('password', 'recovery_key', 'bek')),
               label       TEXT NOT NULL,
               secret_data BLOB NOT NULL,
               created_on  TEXT NOT NULL,
               deleted_on  TEXT
             );
             INSERT INTO case_secret VALUES (7, 'password', 'p', x'70', 'now', NULL);",
        )
        .unwrap();
        let keyfile = "INSERT INTO case_secret (kind, label, secret_data, created_on)
                       VALUES ('keyfile', '/k', x'01', 'now')";
        assert!(conn.execute(keyfile, []).is_err());
        widen_secret_kinds(&conn).unwrap();
        widen_secret_kinds(&conn).unwrap();
        conn.execute(keyfile, []).unwrap();
        let kept: String = conn
            .query_row("SELECT label FROM case_secret WHERE id = 7", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(kept, "p");
    }
}

#[cfg(test)]
mod packed_file_ref_tests {
    use super::*;
    use crate::case::Case;

    /// A v66 case's file table, rebuilt packed: every row, id, name and date
    /// as it was, its indexes and counts kept.
    #[test]
    fn a_v66_file_table_is_packed_with_every_row_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case::create(
            dir.path(),
            "PACK-FILE-REF",
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap();
        let path = case.path().to_path_buf();
        let conn = case.connection();
        let host = crate::case::hosts::create_host(conn, "PC").unwrap();
        let source = crate::case::sources::add_source(
            conn,
            &crate::case::sources::NewSource {
                host_id: host,
                display_name: "disk.dd",
                backend_kind: "local_file",
                origin_path: Some("/tmp/disk.dd"),
                ..Default::default()
            },
        )
        .unwrap();
        conn.execute_batch("DROP TABLE file_ref;").unwrap();
        conn.execute_batch(FILE_REF_V7_TABLE_SQL).unwrap();
        for sql in [
            FILE_TABLE_EXTRAS_SQL,
            TREATABLE_INDEX_SQL,
            FILE_KIND_INDEX_SQL,
            ROW_COUNT_SQL,
        ] {
            conn.execute_batch(sql).unwrap();
        }
        let rows = [
            (
                7,
                "ntfs:5-5",
                Some("a.txt"),
                "/dir/a.txt",
                0,
                Some("2023-11-14 22:13:20"),
                Some("2023-11-14 22:13:20.5"),
            ),
            (
                9,
                "ntfs:6-1",
                Some("dir"),
                "/dir",
                1,
                None,
                Some("2020-01-01 00:00:00"),
            ),
            (
                12,
                "ntfs:8-2",
                Some("odd"),
                "/dir/other",
                0,
                Some("not a date"),
                None,
            ),
            (13, "ntfs:9-2", None, "/dir/none", 0, None, None),
        ];
        for (id, address, name, file_path, is_dir, created, modified) in rows {
            conn.execute(
                "INSERT INTO file_ref (id, source_id, address, name, path, is_dir, created, modified)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![id, source, address, name, file_path, is_dir, created, modified],
            )
            .unwrap();
        }
        conn.pragma_update(None, "user_version", PRE_PACKED_FILE_REF_VERSION)
            .unwrap();
        case.save().unwrap();
        case.close(true).unwrap();

        let case = Case::open(&path).unwrap();
        let conn = case.connection();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        for (id, address, name, file_path, is_dir, created, modified) in rows {
            let read: (String, Option<String>, String, i64, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT address, name, path, is_dir, created, modified FROM file_ref WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .unwrap();
            assert_eq!(
                read,
                (
                    address.to_string(),
                    name.map(String::from),
                    file_path.to_string(),
                    is_dir,
                    created.map(String::from),
                    modified.map(String::from)
                )
            );
        }
        let packed: (Option<String>, i64, String) = conn
            .query_row(
                "SELECT name_kept, name_len, typeof(created_s) FROM file_ref WHERE id = 7",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(packed, (None, 5, "integer".into()));
        let indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'file_ref'
                   AND name IN ('idx_file_ref_path', 'idx_file_ref_parent', 'idx_file_ref_treatable',
                                'idx_file_ref_kind')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(indexes, 4);
        // The counts' triggers are back: a new file is counted.
        let files = || crate::case::file_refs::count_files(conn).unwrap();
        let before = files();
        conn.execute(
            "INSERT INTO file_ref (source_id, address, path) VALUES (?1, 'ntfs:10-1', '/new')",
            [source],
        )
        .unwrap();
        assert_eq!(files(), before + 1);
        case.close(false).unwrap();
    }
}

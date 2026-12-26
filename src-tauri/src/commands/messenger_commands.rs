//! The Messageries view's commands: the conversations of the case, a window of
//! one conversation's messages, its people, the contacts and the files messages
//! carry, and the pictures of those. Reading the case only (but for the
//! miniatures it keeps): what the "Messageries" treatment wrote
//! (`forensics_core::case::messenger`).

use forensics_core::case::item_tags;
use forensics_core::case::messenger as case_messenger;
use serde::Serialize;
use tauri::State;

use super::tag_commands::TagDto;
use super::thumbnail_commands::{make_thumbnails, ThumbnailDto, ThumbnailRequest};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerChatDto {
    pub id: i64,
    pub account_id: i64,
    pub source_id: i64,
    pub source_name: String,
    pub app: String,
    pub account: Option<String>,
    pub key: String,
    pub kind: String,
    pub name: Option<String>,
    pub archived: bool,
    pub hidden: bool,
    pub removed: bool,
    pub unread: i64,
    pub last_message: Option<String>,
    pub created: Option<String>,
    pub creator: Option<String>,
    pub messages: i64,
    pub picture: bool,
}

impl From<case_messenger::ChatRow> for MessengerChatDto {
    fn from(c: case_messenger::ChatRow) -> Self {
        Self {
            id: c.id,
            account_id: c.account_id,
            source_id: c.source_id,
            source_name: c.source_name,
            app: c.app,
            account: c.account,
            key: c.key,
            kind: c.kind,
            name: c.name,
            archived: c.archived,
            hidden: c.hidden,
            removed: c.removed,
            unread: c.unread,
            last_message: c.last_message,
            created: c.created,
            creator: c.creator,
            messages: c.messages,
            picture: c.picture,
        }
    }
}

/// Every conversation of the case, the most recently active first: the
/// Artefacts tab's "Messageries" node.
#[tauri::command(async)]
pub fn get_messenger_chats(state: State<'_, AppState>) -> Result<Vec<MessengerChatDto>, String> {
    state
        .with_case(|case| case_messenger::chats(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| rows.into_iter().map(Into::into).collect())
}

/// The volume's file a message carries.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerFileDto {
    pub file_id: i64,
    pub source_id: i64,
    pub path: String,
    pub address: Option<String>,
    pub size: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerMessageDto {
    pub id: i64,
    pub message_id: Option<String>,
    pub from_me: bool,
    pub sender: Option<String>,
    pub sender_name: Option<String>,
    pub sent: Option<String>,
    pub kind: String,
    pub body: Option<String>,
    pub status: Option<i64>,
    pub starred: bool,
    pub event: Option<i64>,
    pub att_path: Option<String>,
    pub att_url: Option<String>,
    pub att_title: Option<String>,
    pub att_size: Option<i64>,
    pub att_duration: Option<i64>,
    pub att_latitude: Option<f64>,
    pub att_longitude: Option<f64>,
    pub att_contact: Option<String>,
    /// Who and what it answers, when it is a reply.
    pub quote: Option<String>,
    /// The reactions to it, by emoji.
    pub reactions: Option<String>,
    /// Its earlier versions, oldest first, one line each.
    pub edits: Option<String>,
    /// Who it reached and when, one line each.
    pub receipts: Option<String>,
    pub forwarded: Option<i64>,
    pub file: Option<MessengerFileDto>,
    /// The miniature the application kept, when the volume has it.
    pub thumb: Option<MessengerFileDto>,
    /// The miniature the store keeps in its own database (a link's preview, a
    /// place's map), as a `data:` URL.
    pub thumb_data_url: Option<String>,
    /// The tags on it.
    pub tags: Vec<TagDto>,
}

impl From<case_messenger::FileLink> for MessengerFileDto {
    fn from(f: case_messenger::FileLink) -> Self {
        Self {
            file_id: f.file_id,
            source_id: f.source_id,
            path: f.path,
            address: f.address,
            size: f.size,
        }
    }
}

impl From<case_messenger::MessageRow> for MessengerMessageDto {
    fn from(m: case_messenger::MessageRow) -> Self {
        Self {
            id: m.id,
            message_id: m.message_id,
            from_me: m.from_me,
            sender: m.sender,
            sender_name: m.sender_name,
            sent: m.sent,
            kind: m.kind,
            body: m.body,
            status: m.status,
            starred: m.starred,
            event: m.event,
            att_path: m.att_path,
            att_url: m.att_url,
            att_title: m.att_title,
            att_size: m.att_size,
            att_duration: m.att_duration,
            att_latitude: m.att_latitude,
            att_longitude: m.att_longitude,
            att_contact: m.att_contact,
            quote: m.quote,
            reactions: m.reactions,
            edits: m.edits,
            receipts: m.receipts,
            forwarded: m.forwarded,
            file: m.file.map(Into::into),
            thumb: m.thumb.map(Into::into),
            thumb_data_url: m
                .thumb_data
                .as_deref()
                .map(forensics_core::thumbnail::data_url),
            tags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerMemberDto {
    pub identifier: String,
    pub name: Option<String>,
    pub admin: bool,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerPageDto {
    /// Messages in the conversation.
    pub total: i64,
    pub messages: Vec<MessengerMessageDto>,
}

/// `limit` messages of conversation `chat_id` from the `offset`th (oldest
/// first), and how many it has.
#[tauri::command(async)]
pub fn get_messenger_messages(
    state: State<'_, AppState>,
    chat_id: i64,
    offset: i64,
    limit: i64,
) -> Result<MessengerPageDto, String> {
    state
        .with_case(|case| {
            let conn = case.connection();
            let rows = case_messenger::messages(conn, chat_id, offset, limit)?;
            let ids: Vec<i64> = rows.iter().map(|m| m.id).collect();
            let mut tags = item_tags::messenger_tags_of(conn, &ids)?;
            Ok::<_, forensics_core::case::CaseError>(MessengerPageDto {
                total: case_messenger::message_total(conn, chat_id)?,
                messages: rows
                    .into_iter()
                    .map(|row| {
                        let mut dto = MessengerMessageDto::from(row);
                        dto.tags = tags
                            .remove(&dto.id)
                            .unwrap_or_default()
                            .into_iter()
                            .map(TagDto::from)
                            .collect();
                        dto
                    })
                    .collect(),
            })
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// A message with the conversation it is in.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerMessageDetailDto {
    pub chat: MessengerChatDto,
    pub message: MessengerMessageDto,
}

/// One message by its id (with its tags), for the bottom of the tags view when
/// a message is picked there.
#[tauri::command(async)]
pub fn get_messenger_message(
    state: State<'_, AppState>,
    id: i64,
) -> Result<Option<MessengerMessageDetailDto>, String> {
    state
        .with_case(
            |case| -> Result<Option<MessengerMessageDetailDto>, forensics_core::case::CaseError> {
                let conn = case.connection();
                let Some((chat_id, row)) = case_messenger::message_by_id(conn, id)? else {
                    return Ok(None);
                };
                let Some(chat) = case_messenger::chats(conn)?
                    .into_iter()
                    .find(|c| c.id == chat_id)
                else {
                    return Ok(None);
                };
                let mut message = MessengerMessageDto::from(row);
                message.tags = item_tags::messenger_tags_of(conn, &[id])?
                    .remove(&id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(TagDto::from)
                    .collect();
                Ok(Some(MessengerMessageDetailDto {
                    chat: chat.into(),
                    message,
                }))
            },
        )
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// The people of a conversation.
#[tauri::command(async)]
pub fn get_messenger_members(
    state: State<'_, AppState>,
    chat_id: i64,
) -> Result<Vec<MessengerMemberDto>, String> {
    state
        .with_case(|case| case_messenger::members(case.connection(), chat_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|m| MessengerMemberDto {
                    identifier: m.identifier,
                    name: m.name,
                    admin: m.admin,
                    active: m.active,
                })
                .collect()
        })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerContactDto {
    pub id: i64,
    pub account_id: i64,
    pub app: String,
    pub identifier: String,
    pub name: Option<String>,
    pub push_name: Option<String>,
    pub phone: Option<String>,
    pub phone_label: Option<String>,
    pub lid: Option<String>,
    pub about: Option<String>,
    pub about_date: Option<String>,
    pub last_seen: Option<String>,
    pub address_book: bool,
    pub chats: i64,
    pub picture: bool,
}

/// Every contact of the case: the address book's first, by name.
#[tauri::command(async)]
pub fn get_messenger_contacts(
    state: State<'_, AppState>,
) -> Result<Vec<MessengerContactDto>, String> {
    state
        .with_case(|case| case_messenger::contacts(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|c| MessengerContactDto {
                    id: c.id,
                    account_id: c.account_id,
                    app: c.app,
                    identifier: c.identifier,
                    name: c.name,
                    push_name: c.push_name,
                    phone: c.phone,
                    phone_label: c.phone_label,
                    lid: c.lid,
                    about: c.about,
                    about_date: c.about_date,
                    last_seen: c.last_seen,
                    address_book: c.address_book,
                    chats: c.chats,
                    picture: c.picture,
                })
                .collect()
        })
}

/// The conversations a contact is in (their ids, the most recent first).
#[tauri::command(async)]
pub fn get_messenger_contact_chats(
    state: State<'_, AppState>,
    contact_id: i64,
) -> Result<Vec<i64>, String> {
    state
        .with_case(|case| case_messenger::contact_chats(case.connection(), contact_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerMediaRowDto {
    pub message_id: i64,
    pub account_id: i64,
    pub chat_id: i64,
    pub chat_name: Option<String>,
    pub chat_kind: String,
    pub app: String,
    pub sent: Option<String>,
    pub kind: String,
    pub from_me: bool,
    pub sender_name: Option<String>,
    pub title: Option<String>,
    pub path: String,
    pub size: Option<i64>,
    pub file: Option<MessengerFileDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerMediaDto {
    /// How many files match (`rows` holds at most `limit` of them).
    pub total: i64,
    pub rows: Vec<MessengerMediaRowDto>,
}

/// The media (files) the messages of account `account_id` carry, newest first.
/// `presence`: `all`, `present` (the
/// acquisition has them) or `absent` (it lacks them); `search` filters on
/// path, title, conversation and sender.
#[tauri::command(async)]
pub fn get_messenger_media(
    state: State<'_, AppState>,
    account_id: i64,
    presence: String,
    search: String,
    limit: i64,
) -> Result<MessengerMediaDto, String> {
    let presence = match presence.as_str() {
        "present" => case_messenger::Presence::Present,
        "absent" => case_messenger::Presence::Absent,
        _ => case_messenger::Presence::All,
    };
    let page = state
        .with_case(|case| {
            case_messenger::media(
                case.connection(),
                account_id,
                presence,
                search.trim(),
                limit,
            )
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(MessengerMediaDto {
        total: page.total,
        rows: page
            .rows
            .into_iter()
            .map(|r| MessengerMediaRowDto {
                message_id: r.message_id,
                account_id: r.account_id,
                chat_id: r.chat_id,
                chat_name: r.chat_name,
                chat_kind: r.chat_kind,
                app: r.app,
                sent: r.sent,
                kind: r.kind,
                from_me: r.from_me,
                sender_name: r.sender_name,
                title: r.title,
                path: r.path,
                size: r.size,
                file: r.file.map(Into::into),
            })
            .collect(),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerSummaryDto {
    pub account_id: i64,
    pub app: String,
    pub source_id: i64,
    pub source_name: String,
    pub chats: i64,
    pub statuses: i64,
    pub messages: i64,
    pub contacts: i64,
    pub files_present: i64,
    pub files_absent: i64,
    pub media_without_file: i64,
    pub calls: i64,
    /// The databases read, with the files beside them.
    pub databases: Vec<MessengerFileDto>,
}

impl From<case_messenger::AccountSummary> for MessengerSummaryDto {
    fn from(s: case_messenger::AccountSummary) -> Self {
        Self {
            account_id: s.account_id,
            app: s.app,
            source_id: s.source_id,
            source_name: s.source_name,
            chats: s.chats,
            statuses: s.statuses,
            messages: s.messages,
            contacts: s.contacts,
            files_present: s.files_present,
            files_absent: s.files_absent,
            media_without_file: s.media_without_file,
            calls: s.calls,
            databases: s.databases.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerCallRowDto {
    pub message_id: i64,
    pub chat_id: i64,
    pub chat_name: Option<String>,
    pub chat_key: String,
    pub sent: Option<String>,
    pub from_me: bool,
    pub sender_name: Option<String>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerCallsDto {
    /// How many calls match (`rows` holds at most `limit` of them).
    pub total: i64,
    pub rows: Vec<MessengerCallRowDto>,
}

/// The calls of account `account_id`, newest first; `search` filters on the
/// conversation, the person and the call's words.
#[tauri::command(async)]
pub fn get_messenger_calls(
    state: State<'_, AppState>,
    account_id: i64,
    search: String,
    limit: i64,
) -> Result<MessengerCallsDto, String> {
    let page = state
        .with_case(|case| {
            case_messenger::calls(case.connection(), account_id, search.trim(), limit)
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(MessengerCallsDto {
        total: page.total,
        rows: page
            .rows
            .into_iter()
            .map(|r| MessengerCallRowDto {
                message_id: r.message_id,
                chat_id: r.chat_id,
                chat_name: r.chat_name,
                chat_key: r.chat_key,
                sent: r.sent,
                from_me: r.from_me,
                sender_name: r.sender_name,
                text: r.text,
            })
            .collect(),
    })
}

/// What each application's account holds: the counts of the tree's nodes.
#[tauri::command(async)]
pub fn get_messenger_summaries(
    state: State<'_, AppState>,
) -> Result<Vec<MessengerSummaryDto>, String> {
    state
        .with_case(|case| case_messenger::summaries(case.connection()))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| rows.into_iter().map(Into::into).collect())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerFactDto {
    pub key: String,
    pub value: String,
}

/// A database of the application, with the dates the volume gives it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerDatabaseDto {
    pub file: MessengerFileDto,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub time_basis: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerStatsDto {
    pub messages: i64,
    pub sent: i64,
    pub received: i64,
    pub first_message: Option<String>,
    pub last_message: Option<String>,
    pub direct: i64,
    pub groups: i64,
    pub other_chats: i64,
    pub archived: i64,
    pub hidden: i64,
    pub removed: i64,
    pub admin_of: i64,
    pub address_book: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerAccountDto {
    pub summary: MessengerSummaryDto,
    pub identifier: Option<String>,
    pub name: Option<String>,
    pub facts: Vec<MessengerFactDto>,
    pub picture: Option<MessengerFileDto>,
    pub databases: Vec<MessengerDatabaseDto>,
    pub stats: MessengerStatsDto,
}

/// One account's page: what the store says of its owner, its databases, its
/// messages counted.
#[tauri::command(async)]
pub fn get_messenger_account(
    state: State<'_, AppState>,
    account_id: i64,
) -> Result<Option<MessengerAccountDto>, String> {
    let info = state
        .with_case(|case| case_messenger::account_info(case.connection(), account_id))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(info.map(|i| MessengerAccountDto {
        summary: i.summary.into(),
        identifier: i.identifier,
        name: i.name,
        facts: i
            .facts
            .into_iter()
            .map(|f| MessengerFactDto {
                key: f.key,
                value: f.value,
            })
            .collect(),
        picture: i.picture.map(Into::into),
        databases: i
            .databases
            .into_iter()
            .map(|d| MessengerDatabaseDto {
                file: d.file.into(),
                created: d.created,
                modified: d.modified,
                accessed: d.accessed,
                time_basis: d.time_basis,
            })
            .collect(),
        stats: MessengerStatsDto {
            messages: i.stats.messages,
            sent: i.stats.sent,
            received: i.stats.received,
            first_message: i.stats.first_message,
            last_message: i.stats.last_message,
            direct: i.stats.direct,
            groups: i.stats.groups,
            other_chats: i.stats.other_chats,
            archived: i.stats.archived,
            hidden: i.stats.hidden,
            removed: i.stats.removed,
            admin_of: i.stats.admin_of,
            address_book: i.stats.address_book,
        },
    }))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerAppFileDto {
    pub file: MessengerFileDto,
    pub category: &'static str,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub time_basis: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerCategoryCountDto {
    pub category: &'static str,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerAppFilesDto {
    pub total: i64,
    /// How many files each category has (the search applied, not the category).
    pub counts: Vec<MessengerCategoryCountDto>,
    pub rows: Vec<MessengerAppFileDto>,
}

/// The files of an application (`app`) in the sources it was read from, by
/// category (`all`, or one of the categories), databases first.
#[tauri::command(async)]
pub fn get_messenger_app_files(
    state: State<'_, AppState>,
    app: String,
    category: String,
    search: String,
    limit: i64,
) -> Result<MessengerAppFilesDto, String> {
    let category = (category != "all").then_some(category);
    let page = state
        .with_case(|case| {
            case_messenger::app_files(case.connection(), &app, category.as_deref(), &search, limit)
        })
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(MessengerAppFilesDto {
        total: page.total,
        counts: page
            .counts
            .into_iter()
            .map(|(category, count)| MessengerCategoryCountDto { category, count })
            .collect(),
        rows: page
            .rows
            .into_iter()
            .map(|r| MessengerAppFileDto {
                file: r.file.into(),
                category: r.category,
                created: r.created,
                modified: r.modified,
                accessed: r.accessed,
                time_basis: r.time_basis,
            })
            .collect(),
    })
}

/// Pictures asked for at once, at most.
const PICTURES_AT_ONCE: usize = 64;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerPictureDto {
    pub file_id: i64,
    /// `ok` (a picture), `none` (nothing to draw), `failed` (damaged, or the
    /// volume can't be read right now).
    pub state: &'static str,
    pub width: u32,
    pub height: u32,
    pub data_url: Option<String>,
}

/// The pictures of files of the volume (`file_ids`: `file_ref` rows) -- an
/// image, a sticker, a video's frame -- as the conversation draws them. Made
/// by the thumbnail engine (the viewers' own decoders, a recording through the
/// media helper) and kept in the case like the file browser's.
#[tauri::command]
pub async fn get_messenger_pictures(
    state: State<'_, AppState>,
    file_ids: Vec<i64>,
) -> Result<Vec<MessengerPictureDto>, String> {
    let state = (*state).clone();
    tauri::async_runtime::spawn_blocking(move || {
        use std::collections::BTreeMap;
        let mut wanted: BTreeMap<i64, Vec<(i64, ThumbnailRequest)>> = BTreeMap::new();
        let mut out = Vec::new();
        for &file_id in file_ids.iter().take(PICTURES_AT_ONCE) {
            let found = state
                .with_case(|case| {
                    case.connection().query_row(
                        "SELECT source_id, address, name, path FROM file_ref
                         WHERE id = ?1 AND deleted_on IS NULL",
                        [file_id],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, Option<String>>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<String>>(3)?,
                            ))
                        },
                    )
                })
                .map_err(|e| e.to_string())?;
            match found {
                Ok((row, Some(address), name, path)) => wanted.entry(row).or_default().push((
                    file_id,
                    ThumbnailRequest {
                        address,
                        name,
                        path: path.unwrap_or_default(),
                    },
                )),
                _ => out.push(picture(file_id, "none", 0, 0, None)),
            }
        }
        for (row, items) in wanted {
            let Some(source_id) = state.sources_of_row(row).into_iter().next() else {
                // The source isn't open: nothing to read it from.
                out.extend(items.iter().map(|(id, _)| picture(*id, "none", 0, 0, None)));
                continue;
            };
            let requests: Vec<ThumbnailRequest> = items
                .iter()
                .map(|(_, r)| ThumbnailRequest {
                    address: r.address.clone(),
                    name: r.name.clone(),
                    path: r.path.clone(),
                })
                .collect();
            match make_thumbnails(&state, source_id, row, requests) {
                Ok(made) => {
                    let mut by_address: std::collections::HashMap<String, ThumbnailDto> =
                        made.into_iter().map(|t| (t.address.clone(), t)).collect();
                    for (id, r) in items {
                        out.push(match by_address.remove(&r.address) {
                            Some(t) => picture(id, t.state, t.width, t.height, t.data_url),
                            None => picture(id, "failed", 0, 0, None),
                        });
                    }
                }
                Err(_) => out.extend(
                    items
                        .iter()
                        .map(|(id, _)| picture(*id, "failed", 0, 0, None)),
                ),
            }
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn picture(
    file_id: i64,
    state: &'static str,
    width: u32,
    height: u32,
    data_url: Option<String>,
) -> MessengerPictureDto {
    MessengerPictureDto {
        file_id,
        state,
        width,
        height,
        data_url,
    }
}

/// A profile picture asked for: whose (`owner`: `account`, `contact` or
/// `chat`, `key` its identifier).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerAvatarRef {
    pub account_id: i64,
    pub owner: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessengerAvatarDto {
    pub account_id: i64,
    pub owner: String,
    pub key: String,
    /// The miniature, as a `data:` URL.
    pub data_url: String,
}

/// Avatars asked for at once at most.
const AVATARS_AT_ONCE: usize = 500;

/// The profile pictures the case keeps for `refs` (those that have one).
#[tauri::command(async)]
pub fn get_messenger_avatars(
    state: State<'_, AppState>,
    refs: Vec<MessengerAvatarRef>,
) -> Result<Vec<MessengerAvatarDto>, String> {
    let wanted: Vec<(i64, String, String)> = refs
        .into_iter()
        .take(AVATARS_AT_ONCE)
        .map(|r| (r.account_id, r.owner, r.key))
        .collect();
    state
        .with_case(|case| case_messenger::pictures_of(case.connection(), &wanted))
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
        .map(|rows| {
            rows.into_iter()
                .map(|(account_id, owner, key, jpeg)| MessengerAvatarDto {
                    account_id,
                    owner,
                    key,
                    data_url: forensics_core::thumbnail::data_url(&jpeg),
                })
                .collect()
        })
}

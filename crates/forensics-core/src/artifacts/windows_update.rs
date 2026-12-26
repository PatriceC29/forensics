//! Windows Update's history (`SoftwareDistribution\DataStore\DataStore.edb`,
//! table `tbHistory`): every scan, download and installation the update
//! client recorded, with its result code. ESE, read by [`crate::ese`].

use std::collections::HashSet;

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::ese::{Database, Value};
use crate::job::room;

/// Rows read at most.
const MAX_ROWS: usize = 500_000;

/// An OLE automation date (UTC) as `YYYY-MM-DD HH:MM:SS`.
fn ole_date(days: f64) -> Option<String> {
    if !days.is_finite() || !(1.0..2_958_466.0).contains(&days) {
        return None;
    }
    let ms = ((days - 25_569.0) * 86_400_000.0).round() as i64;
    crate::dates::text_of_millis(ms)
}

/// The names Microsoft gives the Windows Update Agent's result codes
/// (`learn.microsoft.com`, "Windows Update error code list by component" and
/// "WUA Success and Error Codes"), sorted by code: success (`WU_S_`) and
/// failure (`WU_E_`) codes of 0x0024xxxx and 0x8024xxxx. Other codes (Win32
/// ones such as 0x80070643, or a code the list lacks) get no name.
const CODE_NAMES: &[(u32, &str)] = &[
    (0x00240001, "WU_S_SERVICE_STOP"),
    (0x00240002, "WU_S_SELFUPDATE"),
    (0x00240003, "WU_S_UPDATE_ERROR"),
    (0x00240004, "WU_S_MARKED_FOR_DISCONNECT"),
    (0x00240005, "WU_S_REBOOT_REQUIRED"),
    (0x00240006, "WU_S_ALREADY_INSTALLED"),
    (0x00240007, "WU_S_ALREADY_UNINSTALLED"),
    (0x00240008, "WU_S_ALREADY_DOWNLOADED"),
    (0x00242015, "WU_S_UH_INSTALLSTILLPENDING"),
    (0x80240001, "WU_E_NO_SERVICE"),
    (0x80240002, "WU_E_MAX_CAPACITY_REACHED"),
    (0x80240003, "WU_E_UNKNOWN_ID"),
    (0x80240004, "WU_E_NOT_INITIALIZED"),
    (0x80240005, "WU_E_RANGEOVERLAP"),
    (0x80240006, "WU_E_TOOMANYRANGES"),
    (0x80240007, "WU_E_INVALIDINDEX"),
    (0x80240008, "WU_E_ITEMNOTFOUND"),
    (0x80240009, "WU_E_OPERATIONINPROGRESS"),
    (0x8024000a, "WU_E_COULDNOTCANCEL"),
    (0x8024000b, "WU_E_CALL_CANCELLED"),
    (0x8024000c, "WU_E_NOOP"),
    (0x8024000d, "WU_E_XML_MISSINGDATA"),
    (0x8024000e, "WU_E_XML_INVALID"),
    (0x8024000f, "WU_E_CYCLE_DETECTED"),
    (0x80240010, "WU_E_TOO_DEEP_RELATION"),
    (0x80240011, "WU_E_INVALID_RELATIONSHIP"),
    (0x80240012, "WU_E_REG_VALUE_INVALID"),
    (0x80240013, "WU_E_DUPLICATE_ITEM"),
    (0x80240014, "WU_E_INVALID_INSTALL_REQUESTED"),
    (0x80240016, "WU_E_INSTALL_NOT_ALLOWED"),
    (0x80240017, "WU_E_NOT_APPLICABLE"),
    (0x80240018, "WU_E_NO_USERTOKEN"),
    (0x80240019, "WU_E_EXCLUSIVE_INSTALL_CONFLICT"),
    (0x8024001a, "WU_E_POLICY_NOT_SET"),
    (0x8024001b, "WU_E_SELFUPDATE_IN_PROGRESS"),
    (0x8024001d, "WU_E_INVALID_UPDATE"),
    (0x8024001e, "WU_E_SERVICE_STOP"),
    (0x8024001f, "WU_E_NO_CONNECTION"),
    (0x80240020, "WU_E_NO_INTERACTIVE_USER"),
    (0x80240021, "WU_E_TIME_OUT"),
    (0x80240022, "WU_E_ALL_UPDATES_FAILED"),
    (0x80240023, "WU_E_EULAS_DECLINED"),
    (0x80240024, "WU_E_NO_UPDATE"),
    (0x80240025, "WU_E_USER_ACCESS_DISABLED"),
    (0x80240026, "WU_E_INVALID_UPDATE_TYPE"),
    (0x80240027, "WU_E_URL_TOO_LONG"),
    (0x80240028, "WU_E_UNINSTALL_NOT_ALLOWED"),
    (0x80240029, "WU_E_INVALID_PRODUCT_LICENSE"),
    (0x8024002a, "WU_E_MISSING_HANDLER"),
    (0x8024002b, "WU_E_LEGACYSERVER"),
    (0x8024002c, "WU_E_BIN_SOURCE_ABSENT"),
    (0x8024002d, "WU_E_SOURCE_ABSENT"),
    (0x8024002e, "WU_E_WU_DISABLED"),
    (0x8024002f, "WU_E_CALL_CANCELLED_BY_POLICY"),
    (0x80240030, "WU_E_INVALID_PROXY_SERVER"),
    (0x80240031, "WU_E_INVALID_FILE"),
    (0x80240032, "WU_E_INVALID_CRITERIA"),
    (0x80240033, "WU_E_EULA_UNAVAILABLE"),
    (0x80240034, "WU_E_DOWNLOAD_FAILED"),
    (0x80240035, "WU_E_UPDATE_NOT_PROCESSED"),
    (0x80240036, "WU_E_INVALID_OPERATION"),
    (0x80240037, "WU_E_NOT_SUPPORTED"),
    (0x80240038, "WU_E_WINHTTP_INVALID_FILE"),
    (0x80240039, "WU_E_TOO_MANY_RESYNC"),
    (0x80240040, "WU_E_NO_SERVER_CORE_SUPPORT"),
    (0x80240041, "WU_E_SYSPREP_IN_PROGRESS"),
    (0x80240042, "WU_E_UNKNOWN_SERVICE"),
    (0x80240043, "WU_E_NO_UI_SUPPORT"),
    (0x80240044, "WU_E_PER_MACHINE_UPDATE_ACCESS_DENIED"),
    (0x80240045, "WU_E_UNSUPPORTED_SEARCHSCOPE"),
    (0x80240046, "WU_E_BAD_FILE_URL"),
    (0x80240047, "WU_E_NOTSUPPORTED"),
    (0x80240048, "WU_E_INVALID_NOTIFICATION_INFO"),
    (0x80240049, "WU_E_OUTOFRANGE"),
    (0x8024004a, "WU_E_SETUP_IN_PROGRESS"),
    (0x80240fff, "WU_E_UNEXPECTED"),
    (0x80241001, "WU_E_MSI_WRONG_VERSION"),
    (0x80241002, "WU_E_MSI_NOT_CONFIGURED"),
    (0x80241003, "WU_E_MSP_DISABLED"),
    (0x80241004, "WU_E_MSI_WRONG_APP_CONTEXT"),
    (0x80241fff, "WU_E_MSP_UNEXPECTED"),
    (0x80242000, "WU_E_UH_REMOTEUNAVAILABLE"),
    (0x80242001, "WU_E_UH_LOCALONLY"),
    (0x80242002, "WU_E_UH_UNKNOWNHANDLER"),
    (0x80242003, "WU_E_UH_REMOTEALREADYACTIVE"),
    (0x80242004, "WU_E_UH_DOESNOTSUPPORTACTION"),
    (0x80242005, "WU_E_UH_WRONGHANDLER"),
    (0x80242006, "WU_E_UH_INVALIDMETADATA"),
    (0x80242007, "WU_E_UH_INSTALLERHUNG"),
    (0x80242008, "WU_E_UH_OPERATIONCANCELLED"),
    (0x80242009, "WU_E_UH_BADHANDLERXML"),
    (0x8024200a, "WU_E_UH_CANREQUIREINPUT"),
    (0x8024200b, "WU_E_UH_INSTALLERFAILURE"),
    (0x8024200c, "WU_E_UH_FALLBACKTOSELFCONTAINED"),
    (0x8024200d, "WU_E_UH_NEEDANOTHERDOWNLOAD"),
    (0x8024200e, "WU_E_UH_NOTIFYFAILURE"),
    (0x8024200f, "WU_E_UH_INCONSISTENT_FILE_NAMES"),
    (0x80242010, "WU_E_UH_FALLBACKERROR"),
    (0x80242011, "WU_E_UH_TOOMANYDOWNLOADREQUESTS"),
    (0x80242012, "WU_E_UH_UNEXPECTEDCBSRESPONSE"),
    (0x80242013, "WU_E_UH_BADCBSPACKAGEID"),
    (0x80242014, "WU_E_UH_POSTREBOOTSTILLPENDING"),
    (0x80242015, "WU_E_UH_POSTREBOOTRESULTUNKNOWN"),
    (0x80242016, "WU_E_UH_POSTREBOOTUNEXPECTEDSTATE"),
    (0x80242017, "WU_E_UH_NEW_SERVICING_STACK_REQUIRED"),
    (0x80242fff, "WU_E_UH_UNEXPECTED"),
    (0x80243001, "WU_E_INSTALLATION_RESULTS_UNKNOWN_VERSION"),
    (0x80243002, "WU_E_INSTALLATION_RESULTS_INVALID_DATA"),
    (0x80243003, "WU_E_INSTALLATION_RESULTS_NOT_FOUND"),
    (0x80243004, "WU_E_TRAYICON_FAILURE"),
    (0x80243ffd, "WU_E_NON_UI_MODE"),
    (0x80243ffe, "WU_E_WUCLTUI_UNSUPPORTED_VERSION"),
    (0x80243fff, "WU_E_AUCLIENT_UNEXPECTED"),
    (0x80244001, "WU_E_PT_SOAPCLIENT_INITIALIZE"),
    (0x80244002, "WU_E_PT_SOAPCLIENT_OUTOFMEMORY"),
    (0x80244003, "WU_E_PT_SOAPCLIENT_GENERATE"),
    (0x80244004, "WU_E_PT_SOAPCLIENT_CONNECT"),
    (0x80244005, "WU_E_PT_SOAPCLIENT_SEND"),
    (0x80244006, "WU_E_PT_SOAPCLIENT_SERVER"),
    (0x80244007, "WU_E_PT_SOAPCLIENT_SOAPFAULT"),
    (0x80244008, "WU_E_PT_SOAPCLIENT_PARSEFAULT"),
    (0x80244009, "WU_E_PT_SOAPCLIENT_READ"),
    (0x8024400a, "WU_E_PT_SOAPCLIENT_PARSE"),
    (0x8024400b, "WU_E_PT_SOAP_VERSION"),
    (0x8024400c, "WU_E_PT_SOAP_MUST_UNDERSTAND"),
    (0x8024400d, "WU_E_PT_SOAP_CLIENT"),
    (0x8024400e, "WU_E_PT_SOAP_SERVER"),
    (0x8024400f, "WU_E_PT_WMI_ERROR"),
    (0x80244010, "WU_E_PT_EXCEEDED_MAX_SERVER_TRIPS"),
    (0x80244011, "WU_E_PT_SUS_SERVER_NOT_SET"),
    (0x80244012, "WU_E_PT_DOUBLE_INITIALIZATION"),
    (0x80244013, "WU_E_PT_INVALID_COMPUTER_NAME"),
    (0x80244015, "WU_E_PT_REFRESH_CACHE_REQUIRED"),
    (0x80244016, "WU_E_PT_HTTP_STATUS_BAD_REQUEST"),
    (0x80244017, "WU_E_PT_HTTP_STATUS_DENIED"),
    (0x80244018, "WU_E_PT_HTTP_STATUS_FORBIDDEN"),
    (0x80244019, "WU_E_PT_HTTP_STATUS_NOT_FOUND"),
    (0x8024401a, "WU_E_PT_HTTP_STATUS_BAD_METHOD"),
    (0x8024401b, "WU_E_PT_HTTP_STATUS_PROXY_AUTH_REQ"),
    (0x8024401c, "WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT"),
    (0x8024401d, "WU_E_PT_HTTP_STATUS_CONFLICT"),
    (0x8024401e, "WU_E_PT_HTTP_STATUS_GONE"),
    (0x8024401f, "WU_E_PT_HTTP_STATUS_SERVER_ERROR"),
    (0x80244020, "WU_E_PT_HTTP_STATUS_NOT_SUPPORTED"),
    (0x80244021, "WU_E_PT_HTTP_STATUS_BAD_GATEWAY"),
    (0x80244022, "WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL"),
    (0x80244023, "WU_E_PT_HTTP_STATUS_GATEWAY_TIMEOUT"),
    (0x80244024, "WU_E_PT_HTTP_STATUS_VERSION_NOT_SUP"),
    (0x80244025, "WU_E_PT_FILE_LOCATIONS_CHANGED"),
    (0x80244026, "WU_E_PT_REGISTRATION_NOT_SUPPORTED"),
    (0x80244027, "WU_E_PT_NO_AUTH_PLUGINS_REQUESTED"),
    (0x80244028, "WU_E_PT_NO_AUTH_COOKIES_CREATED"),
    (0x80244029, "WU_E_PT_INVALID_CONFIG_PROP"),
    (0x8024402a, "WU_E_PT_CONFIG_PROP_MISSING"),
    (0x8024402b, "WU_E_PT_HTTP_STATUS_NOT_MAPPED"),
    (0x8024402c, "WU_E_PT_WINHTTP_NAME_NOT_RESOLVED"),
    (0x8024402f, "WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS"),
    (0x80244030, "WU_E_PT_ECP_INIT_FAILED"),
    (0x80244031, "WU_E_PT_ECP_INVALID_FILE_FORMAT"),
    (0x80244032, "WU_E_PT_ECP_INVALID_METADATA"),
    (0x80244033, "WU_E_PT_ECP_FAILURE_TO_EXTRACT_DIGEST"),
    (0x80244034, "WU_E_PT_ECP_FAILURE_TO_DECOMPRESS_CAB_FILE"),
    (0x80244035, "WU_E_PT_ECP_FILE_LOCATION_ERROR"),
    (0x80244fff, "WU_E_PT_UNEXPECTED"),
    (0x80245001, "WU_E_REDIRECTOR_LOAD_XML"),
    (0x80245002, "WU_E_REDIRECTOR_S_FALSE"),
    (0x80245003, "WU_E_REDIRECTOR_ID_SMALLER"),
    (0x80245fff, "WU_E_REDIRECTOR_UNEXPECTED"),
    (0x80246001, "WU_E_DM_URLNOTAVAILABLE"),
    (0x80246002, "WU_E_DM_INCORRECTFILEHASH"),
    (0x80246003, "WU_E_DM_UNKNOWNALGORITHM"),
    (0x80246004, "WU_E_DM_NEEDDOWNLOADREQUEST"),
    (0x80246005, "WU_E_DM_NONETWORK"),
    (0x80246006, "WU_E_DM_WRONGBITSVERSION"),
    (0x80246007, "WU_E_DM_NOTDOWNLOADED"),
    (0x80246008, "WU_E_DM_FAILTOCONNECTTOBITS"),
    (0x80246009, "WU_E_DM_BITSTRANSFERERROR"),
    (0x8024600a, "WU_E_DM_DOWNLOADLOCATIONCHANGED"),
    (0x8024600b, "WU_E_DM_CONTENTCHANGED"),
    (0x80246fff, "WU_E_DM_UNEXPECTED"),
    (0x80247001, "WU_E_OL_INVALID_SCANFILE"),
    (0x80247002, "WU_E_OL_NEWCLIENT_REQUIRED"),
    (0x80247fff, "WU_E_OL_UNEXPECTED"),
    (0x80248000, "WU_E_DS_SHUTDOWN"),
    (0x80248001, "WU_E_DS_INUSE"),
    (0x80248002, "WU_E_DS_INVALID"),
    (0x80248003, "WU_E_DS_TABLEMISSING"),
    (0x80248004, "WU_E_DS_TABLEINCORRECT"),
    (0x80248005, "WU_E_DS_INVALIDTABLENAME"),
    (0x80248006, "WU_E_DS_BADVERSION"),
    (0x80248007, "WU_E_DS_NODATA"),
    (0x80248008, "WU_E_DS_MISSINGDATA"),
    (0x80248009, "WU_E_DS_MISSINGREF"),
    (0x8024800a, "WU_E_DS_UNKNOWNHANDLER"),
    (0x8024800b, "WU_E_DS_CANTDELETE"),
    (0x8024800c, "WU_E_DS_LOCKTIMEOUTEXPIRED"),
    (0x8024800d, "WU_E_DS_NOCATEGORIES"),
    (0x8024800e, "WU_E_DS_ROWEXISTS"),
    (0x8024800f, "WU_E_DS_STOREFILELOCKED"),
    (0x80248010, "WU_E_DS_CANNOTREGISTER"),
    (0x80248011, "WU_E_DS_UNABLETOSTART"),
    (0x80248013, "WU_E_DS_DUPLICATEUPDATEID"),
    (0x80248014, "WU_E_DS_UNKNOWNSERVICE"),
    (0x80248015, "WU_E_DS_SERVICEEXPIRED"),
    (0x80248016, "WU_E_DS_DECLINENOTALLOWED"),
    (0x80248017, "WU_E_DS_TABLESESSIONMISMATCH"),
    (0x80248018, "WU_E_DS_SESSIONLOCKMISMATCH"),
    (0x80248019, "WU_E_DS_NEEDWINDOWSSERVICE"),
    (0x8024801a, "WU_E_DS_INVALIDOPERATION"),
    (0x8024801b, "WU_E_DS_SCHEMAMISMATCH"),
    (0x8024801c, "WU_E_DS_RESETREQUIRED"),
    (0x8024801d, "WU_E_DS_IMPERSONATED"),
    (0x80248fff, "WU_E_DS_UNEXPECTED"),
    (0x80249001, "WU_E_INVENTORY_PARSEFAILED"),
    (0x80249002, "WU_E_INVENTORY_GET_INVENTORY_TYPE_FAILED"),
    (0x80249003, "WU_E_INVENTORY_RESULT_UPLOAD_FAILED"),
    (0x80249004, "WU_E_INVENTORY_UNEXPECTED"),
    (0x80249005, "WU_E_INVENTORY_WMI_ERROR"),
    (0x8024a000, "WU_E_AU_NOSERVICE"),
    (0x8024a002, "WU_E_AU_NONLEGACYSERVER"),
    (0x8024a003, "WU_E_AU_LEGACYCLIENTDISABLED"),
    (0x8024a004, "WU_E_AU_PAUSED"),
    (0x8024a005, "WU_E_AU_NO_REGISTERED_SERVICE"),
    (0x8024afff, "WU_E_AU_UNEXPECTED"),
    (0x8024c001, "WU_E_DRV_PRUNED"),
    (0x8024c002, "WU_E_DRV_NOPROP_OR_LEGACY"),
    (0x8024c003, "WU_E_DRV_REG_MISMATCH"),
    (0x8024c004, "WU_E_DRV_NO_METADATA"),
    (0x8024c005, "WU_E_DRV_MISSING_ATTRIBUTE"),
    (0x8024c006, "WU_E_DRV_SYNC_FAILED"),
    (0x8024c007, "WU_E_DRV_NO_PRINTER_CONTENT"),
    (0x8024cfff, "WU_E_DRV_UNEXPECTED"),
    (0x8024d001, "WU_E_SETUP_INVALID_INFDATA"),
    (0x8024d002, "WU_E_SETUP_INVALID_IDENTDATA"),
    (0x8024d003, "WU_E_SETUP_ALREADY_INITIALIZED"),
    (0x8024d004, "WU_E_SETUP_NOT_INITIALIZED"),
    (0x8024d005, "WU_E_SETUP_SOURCE_VERSION_MISMATCH"),
    (0x8024d006, "WU_E_SETUP_TARGET_VERSION_GREATER"),
    (0x8024d007, "WU_E_SETUP_REGISTRATION_FAILED"),
    (0x8024d009, "WU_E_SETUP_SKIP_UPDATE"),
    (0x8024d00a, "WU_E_SETUP_UNSUPPORTED_CONFIGURATION"),
    (0x8024d00b, "WU_E_SETUP_BLOCKED_CONFIGURATION"),
    (0x8024d00c, "WU_E_SETUP_REBOOT_TO_FIX"),
    (0x8024d00d, "WU_E_SETUP_ALREADYRUNNING"),
    (0x8024d00e, "WU_E_SETUP_REBOOTREQUIRED"),
    (0x8024d00f, "WU_E_SETUP_HANDLER_EXEC_FAILURE"),
    (0x8024d010, "WU_E_SETUP_INVALID_REGISTRY_DATA"),
    (0x8024d013, "WU_E_SETUP_WRONG_SERVER_VERSION"),
    (0x8024dfff, "WU_E_SETUP_UNEXPECTED"),
    (0x8024e001, "WU_E_EE_UNKNOWN_EXPRESSION"),
    (0x8024e002, "WU_E_EE_INVALID_EXPRESSION"),
    (0x8024e003, "WU_E_EE_MISSING_METADATA"),
    (0x8024e004, "WU_E_EE_INVALID_VERSION"),
    (0x8024e005, "WU_E_EE_NOT_INITIALIZED"),
    (0x8024e006, "WU_E_EE_INVALID_ATTRIBUTEDATA"),
    (0x8024e007, "WU_E_EE_CLUSTER_ERROR"),
    (0x8024efff, "WU_E_EE_UNEXPECTED"),
    (0x8024f001, "WU_E_REPORTER_EVENTCACHECORRUPT"),
    (0x8024f002, "WU_E_REPORTER_EVENTNAMESPACEPARSEFAILED"),
    (0x8024f003, "WU_E_INVALID_EVENT"),
    (0x8024f004, "WU_E_SERVER_BUSY"),
    (0x8024ffff, "WU_E_REPORTER_UNEXPECTED"),
];

fn code_name(n: i64) -> Option<&'static str> {
    let code = n as i32 as u32;
    CODE_NAMES
        .binary_search_by_key(&code, |(c, _)| *c)
        .ok()
        .map(|i| CODE_NAMES[i].1)
}

/// What `Status` stands for, where the update API says so: compared on a
/// Windows 11 machine, the entries it lists with `Status` 1 are installations
/// that succeeded, 7 failed, 8 aborted. 2 and 3 are in the database only (the
/// API does not list them): no meaning is given them.
fn outcome(status: i64) -> Option<&'static str> {
    match status {
        1 => Some("succeeded"),
        7 => Some("failed"),
        8 => Some("aborted"),
        _ => None,
    }
}

/// An HRESULT as `0x80240034`.
fn hresult(n: i64) -> String {
    format!("{:#010x}", n as i32 as u32)
}

fn put_outcome(r: &mut NewArtifact, status: i64) {
    if let Some(o) = outcome(status) {
        r.data.insert("outcome".into(), o.into());
    }
}

/// The artefacts of `DataStore.edb` the user asked for.
pub fn read(input: &Input, wanted: &HashSet<&str>) -> Result<Vec<NewArtifact>, String> {
    let db =
        Database::open_with_logs(input.source.clone(), input.sibling).map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    if wanted.contains("windows_update.history") {
        rows.extend(history(&db)?);
    }
    if wanted.contains("windows_update.files") {
        rows.extend(files(&db)?);
    }
    super::mark_db_state(&mut rows, &super::ese_state(&db));
    Ok(rows)
}

fn history(db: &Database) -> Result<Vec<NewArtifact>, String> {
    let Some(t) = db.table("tbHistory") else {
        return Ok(Vec::new());
    };
    let at = |name: &str| t.column(name);
    let (id, status, mapped, unmapped, update, date) = (
        at("IdEvent"),
        at("Status"),
        at("MappedResult"),
        at("UnmappedResult"),
        at("UpdateId"),
        at("Date"),
    );
    let (client, title, description, support) = (
        at("ClientId"),
        at("Title"),
        at("Description"),
        at("SupportUrl"),
    );
    let mut rows = Vec::new();
    db.scan(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let text = |i| match get(i) {
            Some(Value::Text(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        };
        let when = match get(date) {
            Some(Value::Real(d)) => ole_date(*d),
            _ => None,
        };
        let mut r = NewArtifact {
            kind: "windows_update.history".into(),
            occurred: when.clone(),
            origin_locator: get(id)
                .and_then(Value::as_int)
                .map(|n| format!("tbHistory event {n}")),
            ..Default::default()
        };
        let (title, client) = (text(title), text(client));
        r.title = title.clone().or_else(|| client.clone());
        let d = &mut r.data;
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                d.insert(k.into(), v.into());
            }
        };
        put("date", when);
        put("title", title);
        put("client", client);
        put("description", text(description));
        put("support_url", text(support));
        put("result", get(mapped).and_then(Value::as_int).map(hresult));
        put(
            "result_name",
            get(mapped)
                .and_then(Value::as_int)
                .and_then(code_name)
                .map(String::from),
        );
        put(
            "detail_result",
            get(unmapped)
                .and_then(Value::as_int)
                .filter(|n| *n != 0)
                .map(hresult),
        );
        put(
            "update_id",
            match get(update) {
                Some(Value::Bytes(b)) => super::guid(b),
                _ => None,
            },
        );
        if let Some(n) = get(status).and_then(Value::as_int) {
            r.data.insert("status".into(), n.into());
            put_outcome(&mut r, n);
        }
        rows.push(r);
        room(rows.len(), MAX_ROWS, "updates")
    })
    .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// A FILETIME stored as eight bytes; all ones (or zero) is "never".
fn filetime_bytes(v: Option<&Value>) -> Option<String> {
    let Some(Value::Bytes(b)) = v else {
        return None;
    };
    let ticks = u64::from_le_bytes(<[u8; 8]>::try_from(b.as_slice()).ok()?);
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    crate::filesystem::archive::filetime_utc(ticks)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The URLs of a file: a value (or a list of them) of a 16-byte server id and
/// the URL in UTF-16, ending in NUL.
fn urls(v: Option<&Value>) -> Vec<String> {
    let one = |b: &[u8]| -> Option<String> {
        let units: Vec<u16> = b
            .get(16..)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let url = String::from_utf16_lossy(&units);
        // The text ends at its NUL; what follows is leftover.
        let url = url.split('\0').next().unwrap_or_default();
        url.starts_with("http").then(|| url.to_string())
    };
    match v {
        Some(Value::Bytes(b)) => one(b).into_iter().collect(),
        Some(Value::List(l)) => l
            .iter()
            .filter_map(|v| match v {
                Value::Bytes(b) => one(b),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `tbFiles`: the files the update client downloaded.
fn files(db: &Database) -> Result<Vec<NewArtifact>, String> {
    let Some(t) = db.table("tbFiles") else {
        return Ok(Vec::new());
    };
    let at = |name: &str| t.column(name);
    let (id, size, modified, expires, status) = (
        at("IdFileLocal"),
        at("Size"),
        at("Modified"),
        at("ExpireDate"),
        at("DownloadStatus"),
    );
    let (name, target, links) = (at("Name"), at("LocalTargetPath"), at("Urls"));
    let (digest, algorithm, strong, strong_algorithm) = (
        at("Digest"),
        at("DigestAlgorithm"),
        at("StrongDigest"),
        at("StrongDigestALgorithm"),
    );
    let mut rows = Vec::new();
    db.scan(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        let text = |i| match get(i) {
            Some(Value::Text(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        };
        // The table also lists the server's catalogue (some ten thousand
        // language packs the machine never fetched): a file is one that was
        // given a place in `SoftwareDistribution\Download`.
        let Some(local_path) = text(target) else {
            return true;
        };
        let modified = filetime_bytes(get(modified));
        let mut r = NewArtifact {
            kind: "windows_update.files".into(),
            occurred: modified.clone(),
            origin_locator: get(id)
                .and_then(Value::as_int)
                .map(|n| format!("tbFiles file {n}")),
            ..Default::default()
        };
        let name = text(name);
        r.title = name.clone();
        let d = &mut r.data;
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                d.insert(k.into(), v.into());
            }
        };
        put("name", name);
        put("modified", modified);
        put("expires", filetime_bytes(get(expires)));
        put("local_path", Some(local_path));
        let links = urls(get(links));
        put("urls", (!links.is_empty()).then(|| links.join(" ; ")));
        // A digest is named by its algorithm: only SHA-1 and SHA-256 have a column.
        for (value, alg) in [
            (get(digest), text(algorithm)),
            (get(strong), text(strong_algorithm)),
        ] {
            let Some(Value::Bytes(b)) = value else {
                continue;
            };
            match alg.as_deref().map(str::to_ascii_uppercase).as_deref() {
                Some("SHA1") => put("sha1", Some(hex(b))),
                Some("SHA256") => put("sha256", Some(hex(b))),
                _ => {}
            }
        }
        if let Some(n) = get(size).and_then(Value::as_int) {
            r.data.insert("size".into(), n.into());
        }
        if let Some(n) = get(status).and_then(Value::as_int) {
            r.data.insert("download_status".into(), n.into());
        }
        rows.push(r);
        room(rows.len(), MAX_ROWS, "updates")
    })
    .map_err(|e| e.to_string())?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_addresses_are_read_from_a_value_or_a_list() {
        let url = |u: &str| -> Value {
            let mut b = vec![7u8; 16];
            b.extend(u.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
            Value::Bytes(b)
        };
        assert_eq!(
            urls(Some(&url("http://download.windowsupdate.com/a.cab"))),
            ["http://download.windowsupdate.com/a.cab"]
        );
        let list = Value::List(vec![url("http://a/x"), url("https://b/y"), Value::Int(3)]);
        assert_eq!(urls(Some(&list)), ["http://a/x", "https://b/y"]);
        // What follows the NUL is not part of the address.
        let mut b = vec![7u8; 16];
        b.extend(
            "http://a/z"
                .encode_utf16()
                .chain([0, 0x72d4])
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(urls(Some(&Value::Bytes(b))), ["http://a/z"]);
        // Not an address: nothing.
        assert!(urls(Some(&url("ftp://nothing"))).is_empty());
        assert!(urls(Some(&Value::Bytes(vec![1; 5]))).is_empty());
        assert!(urls(None).is_empty());
    }

    #[test]
    fn a_filetime_of_all_ones_is_never() {
        let never = Value::Bytes(vec![255; 8]);
        assert_eq!(filetime_bytes(Some(&never)), None);
        assert_eq!(filetime_bytes(Some(&Value::Bytes(vec![0; 8]))), None);
        // 2024-01-01 00:00:00 UTC.
        let t = ((1_704_067_200u64 + 11_644_473_600) * 10_000_000)
            .to_le_bytes()
            .to_vec();
        assert_eq!(
            filetime_bytes(Some(&Value::Bytes(t))).as_deref(),
            Some("2024-01-01 00:00:00")
        );
    }

    #[test]
    fn code_names_are_sorted_and_found() {
        assert!(CODE_NAMES.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(code_name(-2145124300), Some("WU_E_DOWNLOAD_FAILED"));
        assert_eq!(code_name(0x240006), Some("WU_S_ALREADY_INSTALLED"));
        assert_eq!(code_name(0), None);
        // A Win32 code is not one of the agent's.
        assert_eq!(code_name(-2147023805), None);
    }
}

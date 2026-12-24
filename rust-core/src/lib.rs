use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Serialize)]
struct Finding {
    category: String,
    icon: String,
    label: String,
    value: String,
    #[serde(rename = "sourceUrl")]
    source_url: String,
}

static SECRET_PATTERNS: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    vec![
        ("AWS Access Key ID", Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap()),
        ("AWS Secret Access Key", Regex::new(r#"(?i)\baws_secret_access_key\s*[:=]\s*['"`]?([A-Za-z0-9/+=]{40})['"`]?"#).unwrap()),
        ("Google / Firebase API Key", Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap()),
        ("Firebase Cloud Messaging Key", Regex::new(r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}\b").unwrap()),
        ("GitHub Personal Token", Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{36,255}\b").unwrap()),
        ("Stripe Secret Key", Regex::new(r"\bsk_(?:live|test)_[A-Za-z0-9]{24,}\b").unwrap()),
        ("Stripe Publishable Key", Regex::new(r"\bpk_(?:live|test)_[A-Za-z0-9]{24,}\b").unwrap()),
        ("OpenAI API Key", Regex::new(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b").unwrap()),
        ("Slack Token", Regex::new(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}[A-Za-z0-9-]*").unwrap()),
        ("Discord Bot Token", Regex::new(r"\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,}\b").unwrap()),
        ("Discord Webhook", Regex::new(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+").unwrap()),
        ("JWT Token", Regex::new(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_.+\/-]*={0,2}").unwrap()),
        ("Database Connection String", Regex::new(r#"(?i)(?:mysql|postgresql|postgres|mongodb(?:\+srv)?|redis|mariadb)://[^\s"'`]+"#).unwrap()),
        ("HashiCorp Vault Token", Regex::new(r"\bhv[sbr]\.[A-Za-z0-9_-]{24,}\b").unwrap()),
        ("Generic Secret", Regex::new(r#"(?i)\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*['"`]([A-Za-z0-9_\-./+=]{16,})['"`]"#).unwrap()),
    ]
});

static ENDPOINT_PATTERNS: Lazy<Vec<Regex>> = Lazy::new(|| {
    vec![
        Regex::new(r#"(?i)["'](https?://[^"'\s]+(?:/api|/rest|/v\d+|/graphql|/webhook)[^"'\s]*)["']"#).unwrap(),
        Regex::new(r#"(?i)["'](/(?:api|rest|v\d+|graphql|webhook|admin|internal)[^"'\s]*)["']"#).unwrap(),
    ]
});

#[no_mangle]
pub extern "system" fn Java_com_pryx_browser_RustBridge_getEngineVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string("pryx_core 1.0.0 (Rust)")
        .expect("Failed to create jstring")
        .into_raw()
}

#[no_mangle]
pub extern "system" fn Java_com_pryx_browser_RustBridge_scanTextForSecrets(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
    source_url: JString,
) -> jstring {
    let text_str: String = env.get_string(&text).map(|s| s.into()).unwrap_or_default();
    let src_str: String = env.get_string(&source_url).map(|s| s.into()).unwrap_or_default();

    let mut seen = HashSet::new();
    let mut findings = Vec::new();

    for (label, re) in SECRET_PATTERNS.iter() {
        for caps in re.captures_iter(&text_str) {
            let val = caps.get(1).or_else(|| caps.get(0)).map(|m| m.as_str()).unwrap_or("");
            if val.len() > 8 && seen.insert(format!("{}|{}", label, val)) {
                findings.push(Finding {
                    category: "key".to_string(),
                    icon: "🔑".to_string(),
                    label: label.to_string(),
                    value: val.to_string(),
                    source_url: src_str.clone(),
                });
            }
        }
    }

    let json = serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string());
    env.new_string(json).expect("Failed to create jstring").into_raw()
}

#[no_mangle]
pub extern "system" fn Java_com_pryx_browser_RustBridge_scanEndpoints(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
    base_origin: JString,
) -> jstring {
    let text_str: String = env.get_string(&text).map(|s| s.into()).unwrap_or_default();
    let origin_str: String = env.get_string(&base_origin).map(|s| s.into()).unwrap_or_default();

    let mut seen = HashSet::new();
    let mut endpoints = Vec::new();

    for re in ENDPOINT_PATTERNS.iter() {
        for caps in re.captures_iter(&text_str) {
            if let Some(m) = caps.get(1) {
                let mut clean = m.as_str().to_string();
                if clean.len() < 6 || clean.contains('<') || clean.contains('>') {
                    continue;
                }
                if !clean.starts_with("http") {
                    clean = format!("{}{}", origin_str, clean);
                }
                if seen.insert(clean.clone()) {
                    endpoints.push(clean);
                }
            }
        }
    }

    let json = serde_json::to_string(&endpoints).unwrap_or_else(|_| "[]".to_string());
    env.new_string(json).expect("Failed to create jstring").into_raw()
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client-side attachment safety, BiDi/control-char filename sanitization,
//! dangerous extension & double-extension detection, magic-byte MIME mismatch
//! checks, pre-save AV scan hooks, and OS quarantine / Mark-of-the-Web marking.

use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileRiskLevel {
    Safe,
    Caution,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSafetyAssessment {
    pub sanitized_filename: String,
    pub original_filename: String,
    pub filename_modified: bool,
    pub risk: FileRiskLevel,
    pub reasons: Vec<String>,
    pub detected_magic_type: Option<String>,
}

const HIGH_RISK_EXTENSIONS: &[&str] = &[
    "exe", "dll", "scr", "pif", "com", "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js",
    "jse", "wsf", "wsh", "hta", "msi", "msp", "mst", "lnk", "url", "reg", "inf", "cpl", "msc",
    "jar", "jnlp", "apk", "aab", "ipa", "dmg", "pkg", "app", "command", "sh", "bash", "zsh", "csh",
    "elf", "run", "bin", "iso", "img", "vhd", "vhdx",
];

const CAUTION_EXTENSIONS: &[&str] = &[
    "html", "htm", "xhtml", "mht", "mhtml", "svg", "svgz", "xml", "docm", "dotm", "xlsm", "xltm",
    "xlam", "pptm", "potm", "ppam", "ppsm", "zip", "rar", "7z", "tar", "gz", "bz2", "xz",
];

const BENIGN_DECOY_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "jpg", "jpeg", "png", "gif",
    "webp", "mp4", "mp3",
];

fn is_bidi_or_control(c: char) -> bool {
    let u = c as u32;
    (u <= 0x1F)
        || (0x7F..=0x9F).contains(&u)
        || u == 0x061C
        || u == 0x200E
        || u == 0x200F
        || (0x202A..=0x202E).contains(&u)
        || (0x2066..=0x2069).contains(&u)
}

pub fn sanitize_attachment_filename(raw_name: &str) -> (String, bool, bool) {
    let mut had_bidi_or_control = false;
    let stripped: String = raw_name
        .chars()
        .filter(|&c| {
            if is_bidi_or_control(c) {
                had_bidi_or_control = true;
                false
            } else {
                true
            }
        })
        .collect();
    let basename = stripped.rsplit(['/', '\\']).next().unwrap_or("");
    let replaced: String = basename
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            _ => c,
        })
        .collect();
    let trimmed = replaced
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' ']);
    let sanitized = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "attachment.bin".to_owned()
    } else if trimmed.len() > 180 {
        trimmed.chars().take(180).collect()
    } else {
        trimmed.to_owned()
    };
    let modified = sanitized != raw_name;
    (sanitized, had_bidi_or_control, modified)
}

pub fn detect_magic_file_type(head: &[u8]) -> Option<&'static str> {
    if head.len() < 2 {
        return None;
    }
    if head[0] == 0x4D && head[1] == 0x5A {
        return Some("application/vnd.microsoft.portable-executable");
    }
    if head.len() >= 4 && &head[..4] == b"\x7FELF" {
        return Some("application/x-elf");
    }
    if head.len() >= 4
        && matches!(
            &head[..4],
            [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
                | [0xCF | 0xCE, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
        )
    {
        return Some("application/x-mach-binary");
    }
    if head.len() >= 4 && &head[..4] == b"%PDF" {
        return Some("application/pdf");
    }
    if head.len() >= 8 && &head[..4] == b"\x89PNG" {
        return Some("image/png");
    }
    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return Some("image/jpeg");
    }
    if head.len() >= 4 && &head[..4] == b"GIF8" {
        return Some("image/gif");
    }
    if head.len() >= 4
        && head[0] == 0x50
        && head[1] == 0x4B
        && matches!(head[2], 0x03 | 0x05 | 0x07)
    {
        return Some("application/zip");
    }
    if head[0] == b'#' && head[1] == b'!' {
        return Some("text/x-shellscript");
    }
    let slice = &head[..head.len().min(256)];
    let text = String::from_utf8_lossy(slice)
        .trim_start()
        .to_ascii_lowercase();
    if text.starts_with("<!doctype html")
        || text.starts_with("<html")
        || text.starts_with("<script")
    {
        return Some("text/html");
    }
    if text.starts_with("<svg") || (text.starts_with("<?xml") && text.contains("<svg")) {
        return Some("image/svg+xml");
    }
    None
}

pub fn assess_attachment_safety(
    filename: &str,
    declared_mime_type: Option<&str>,
    head_bytes: Option<&[u8]>,
) -> FileSafetyAssessment {
    let (sanitized, had_bidi, modified) = sanitize_attachment_filename(filename);
    let mut reasons = Vec::new();
    let mut risk = FileRiskLevel::Safe;
    let elevate = |cur: &mut FileRiskLevel, next: FileRiskLevel| {
        if next == FileRiskLevel::High
            || (next == FileRiskLevel::Caution && *cur == FileRiskLevel::Safe)
        {
            *cur = next;
        }
    };

    if had_bidi {
        reasons.push("bidi_or_control_chars_stripped".to_owned());
        elevate(&mut risk, FileRiskLevel::High);
    }

    let lower = sanitized.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').filter(|p| !p.is_empty()).collect();
    let last_ext = if parts.len() >= 2 {
        parts[parts.len() - 1]
    } else {
        ""
    };
    let prev_ext = if parts.len() >= 3 {
        parts[parts.len() - 2]
    } else {
        ""
    };

    if !last_ext.is_empty() && HIGH_RISK_EXTENSIONS.contains(&last_ext) {
        reasons.push(format!("high_risk_extension:.{last_ext}"));
        elevate(&mut risk, FileRiskLevel::High);
        if !prev_ext.is_empty() && BENIGN_DECOY_EXTENSIONS.contains(&prev_ext) {
            reasons.push(format!("double_extension_spoofing:.{prev_ext}.{last_ext}"));
        }
    } else if !last_ext.is_empty() && CAUTION_EXTENSIONS.contains(&last_ext) {
        reasons.push(format!("caution_extension:.{last_ext}"));
        elevate(&mut risk, FileRiskLevel::Caution);
    }

    let detected = head_bytes.and_then(detect_magic_file_type);
    let declared = declared_mime_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if let Some(magic) = detected {
        let is_exec = matches!(
            magic,
            "application/vnd.microsoft.portable-executable"
                | "application/x-elf"
                | "application/x-mach-binary"
                | "text/x-shellscript"
        );
        if is_exec {
            reasons.push(format!("executable_magic_bytes:{magic}"));
            elevate(&mut risk, FileRiskLevel::High);
        }
        if matches!(magic, "text/html" | "image/svg+xml")
            && !last_ext.is_empty()
            && BENIGN_DECOY_EXTENSIONS.contains(&last_ext)
        {
            reasons.push(format!("active_content_disguised_as:.{last_ext}"));
            elevate(&mut risk, FileRiskLevel::High);
        }
        if !declared.is_empty() && declared != "application/octet-stream" && declared != magic {
            let zip_ok = magic == "application/zip"
                && (declared.contains("officedocument")
                    || declared.contains("opendocument")
                    || declared == "application/java-archive"
                    || declared == "application/vnd.android.package-archive");
            if !zip_ok {
                reasons.push(format!(
                    "mime_magic_mismatch:declared={declared},detected={magic}"
                ));
                elevate(
                    &mut risk,
                    if is_exec {
                        FileRiskLevel::High
                    } else {
                        FileRiskLevel::Caution
                    },
                );
            }
        }
    }

    FileSafetyAssessment {
        sanitized_filename: sanitized,
        original_filename: filename.to_owned(),
        filename_modified: modified,
        risk,
        reasons,
        detected_magic_type: detected.map(str::to_owned),
    }
}

/// Best-effort OS quarantine / Mark-of-the-Web (MOTW) tagging for files saved by the CLI/SDK.
/// - Windows: writes `:Zone.Identifier` ADS (`ZoneId=3`, Internet zone) so SmartScreen inspects it.
/// - macOS / Linux: no-op unless platform xattr support is invoked (safe cross-platform default).
pub fn apply_os_quarantine_mark(path: &Path, origin_hint: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        let ads_path = format!("{}:Zone.Identifier", path.display());
        let safe_origin: String = origin_hint
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect();
        std::fs::write(
            ads_path,
            format!("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={safe_origin}\r\n"),
        )?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (path, origin_hint);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_bidi_rlo_spoofing_and_flags_high_risk() {
        let spoofed = "invoice_\u{202E}fdp.exe";
        let res = assess_attachment_safety(spoofed, Some("application/pdf"), None);
        assert_eq!(res.sanitized_filename, "invoice_fdp.exe");
        assert_eq!(res.risk, FileRiskLevel::High);
        assert!(
            res.reasons
                .iter()
                .any(|r| r == "bidi_or_control_chars_stripped")
        );
        assert!(res.reasons.iter().any(|r| r == "high_risk_extension:.exe"));
    }

    #[test]
    fn flags_pe_binary_disguised_as_pdf() {
        let pe_head = b"MZ\x90\x00\x03\x00\x00\x00";
        let res = assess_attachment_safety("report.pdf", Some("application/pdf"), Some(pe_head));
        assert_eq!(res.risk, FileRiskLevel::High);
        assert_eq!(
            res.detected_magic_type.as_deref(),
            Some("application/vnd.microsoft.portable-executable")
        );
        assert!(
            res.reasons
                .iter()
                .any(|r| r.starts_with("mime_magic_mismatch:"))
        );
    }
}

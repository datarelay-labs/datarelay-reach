//! What somebody who helps with this server needs to see, as one ZIP file of JSON, in the manner of DataRelay Control: how the
//! server is, what is set and what was administered last. Nothing in it opens anything: no password, code, key, token or
//! webhook address, no target site, no file of Work and nothing a person or an AI client did there.
use crate::{
    alerts::digest,
    platform::{apart, iso, unavailable, Answer, Server},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reach_gateway::member::{console::api::Asker, journal};
use serde_json::{json, Value};

const AUDIT: usize = 100;

/// The check sum of the ZIP format (CRC-32).
fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |mut sum, byte| {
        sum ^= u32::from(*byte);
        for _ in 0..8 {
            sum = sum >> 1 ^ (0xedb8_8320 & (sum & 1).wrapping_neg());
        }
        sum
    })
}

/// A ZIP file of the named texts, stored as they are. The names are ASCII and the whole is far below the limits of the
/// format.
fn zip(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::<u8>::new(), Vec::<u8>::new());
    for (name, bytes) in files {
        let at = out.len() as u32;
        let mut fields = Vec::new();
        // Version 2.0, no flags, stored, 1980-01-01 00:00: when it was made is in the manifest.
        for word in [20u16, 0, 0, 0, 0x21] {
            fields.extend_from_slice(&word.to_le_bytes());
        }
        for long in [crc(bytes), bytes.len() as u32, bytes.len() as u32] {
            fields.extend_from_slice(&long.to_le_bytes());
        }
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&fields);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(bytes);
        directory.extend_from_slice(b"PK\x01\x02");
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&fields);
        // No comment, first disk, no attributes.
        directory.extend_from_slice(&[0; 10]);
        directory.extend_from_slice(&at.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let (at, count) = (out.len() as u32, files.len() as u16);
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

impl Server {
    pub(crate) async fn support_bundle(&self, asker: &Asker) -> Answer {
        let part =
            |answer: Answer| answer.unwrap_or_else(|why| json!({"unavailable": why.message}));
        let health = part(self.health().await);
        let retention = part(self.retention().await);
        let backups = part(self.backups().await);
        let network = match &self.edge {
            Some(_) => part(self.network().await),
            None => json!({"unavailable": "This server has no reach-edge service."}),
        };
        let accounts: Vec<_> = self
            .auth
            .all_accounts()
            .into_iter()
            .map(|view| {
                json!({"username": view.id, "role": view.grade.label(), "disabled": view.disabled,
                    "teams": view.teams.iter().map(|(team, _)| team).collect::<Vec<_>>(),
                    "authenticatorApp": view.mfa, "lastSignInAt": view.signed_in.map(iso)})
            })
            .collect();
        let store = self.store.clone();
        let (alerts, events) = apart(move || {
            (
                Self::alerts_told(&store),
                journal::events(&store).unwrap_or_default(),
            )
        })
        .await?;
        let events: Vec<_> = events
            .iter()
            .rev()
            .take(AUDIT)
            .map(|e| {
                json!({"id": e.id, "time": iso(e.time), "actor": e.actor, "action": e.action, "kind": e.kind,
                    "target": e.target, "team": e.team, "success": e.success, "summary": e.summary})
            })
            .collect();
        let made = iso(crate::now());
        let mut files = vec![
            ("accounts.json", json!(accounts)),
            ("alerts.json", alerts),
            ("audit_recent.json", json!(events)),
            (
                "backups_and_retention.json",
                json!({"backups": backups, "retention": retention}),
            ),
            ("health.json", health),
            ("network.json", network),
        ];
        let names: Vec<_> = files.iter().map(|(name, _)| *name).collect();
        let manifest = json!({"bundle_format": "reach-support-bundle-v1", "generated_at_utc": made, "generated_by": asker.id,
            "origin": self.auth.origin(), "files": names, "limits": {"audit": AUDIT},
            "left_out": ["passwords, codes, keys and tokens", "webhook addresses", "registered applications and target sign-ins",
                "files and content of Work"]});
        files.push(("manifest.json", manifest));
        let files: Vec<(&str, Vec<u8>)> = files
            .into_iter()
            .map(|(name, value)| (name, serde_json::to_vec_pretty(&value).unwrap_or_default()))
            .collect();
        let zip = zip(&files);
        if zip.len() > 16 * 1024 * 1024 {
            return Err(unavailable("The support bundle is too large."));
        }
        let hash = digest(&zip);
        self.note(
            &asker.id,
            "support_bundle_made",
            "server",
            "server",
            true,
            format!("{} bytes, SHA-256 {}", zip.len(), &hash[..16]),
        );
        let stamp: String = made
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(15)
            .collect();
        Ok(
            json!({"name": format!("reach-support-{stamp}.zip"), "bytes": zip.len(), "sha256": hash,
            "files": Value::from(names), "data": STANDARD.encode(zip)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_opens_as_a_zip_with_what_was_put_in() {
        assert_eq!(crc(b"123456789"), 0xcbf4_3926);
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("a.zip");
        let files = [
            ("one.json", b"{\"a\":1}".to_vec()),
            ("two.json", b"[]".to_vec()),
        ];
        std::fs::write(&path, zip(&files)).unwrap();
        let script = "import sys,zipfile\nz=zipfile.ZipFile(sys.argv[1])\nassert z.testzip() is None\nprint({n:z.read(n).decode() for n in z.namelist()})";
        let output = std::process::Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            r#"{'one.json': '{"a":1}', 'two.json': '[]'}"#
        );
    }
}

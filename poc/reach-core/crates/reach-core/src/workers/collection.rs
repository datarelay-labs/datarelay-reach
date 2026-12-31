use super::*;
use serde_json::Map;

/// A part of a file name: what file systems and shells take, no more than `most` bytes of it, cut between characters.
fn part(text: &str, default: &str, most: usize) -> String {
    let mut clean = String::new();
    for c in text.chars().filter(|c| {
        !c.is_control()
            && !"/\\\"<>:|?*%;".contains(*c)
            && !matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
    }) {
        if clean.len() + c.len_utf8() > most {
            break;
        }
        clean.push(c);
    }
    let clean = clean.trim_matches([' ', '.']);
    if clean.is_empty() {
        default.into()
    } else {
        clean.into()
    }
}

fn capture_name(app: &str, zone: &str, data: &Map<String, Value>) -> String {
    let time = data
        .get("captured_at")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .unwrap_or_else(jiff::Timestamp::now);
    let stamp = time
        .in_tz(zone)
        .map(|local| local.strftime("%Y-%m-%d %H%M%S").to_string())
        .unwrap_or_else(|_| time.strftime("%Y-%m-%d %H%M%S").to_string());
    let title = data
        .get("source_title")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let tile = data
        .get("tile")
        .and_then(|t| {
            Some(format!(
                " - {} of {}",
                t["index"].as_u64()?.checked_add(1)?,
                t["total_tiles"].as_u64()?
            ))
        })
        .unwrap_or_default();
    format!(
        "{} - {} - {stamp}{tile}.png",
        part(app, "Application", 48),
        part(title, "Page", 120)
    )
}

impl Workers {
    pub(super) fn collection(
        &self,
        place: &Place,
        data: &Map<String, Value>,
    ) -> Map<String, Value> {
        let member = &place.member;
        let mut facts = Map::new();
        let app = self
            .settings
            .registry
            .list(member)
            .unwrap_or_default()
            .into_iter()
            .find(|s| s.site_id.to_string() == place.site)
            .map(|s| s.alias)
            .unwrap_or_else(|| "Public web".to_owned());
        if data.get("kind").is_none() {
            let (own, server) = self.settings.auth.timezones(member);
            let zone = own.or(server).unwrap_or_else(|| "UTC".into());
            facts.insert("name".into(), json!(capture_name(&app, &zone, data)));
        }
        facts.insert("application".into(), json!(app));
        if let Some(record) = self
            .settings
            .works
            .open_of(member)
            .unwrap_or_default()
            .into_iter()
            .find(|r| r.id == place.work)
        {
            facts.insert("work_label".into(), json!(record.label));
            facts.insert("connection_ref".into(), json!(digest(&record.principal)));
            if let Some(grants) = self.grants.get() {
                let rows = grants.portal_grants(|extra| {
                    serde_json::from_str::<Value>(extra).is_ok_and(|v| v["m"] == *member)
                });
                if let Some(client) =
                    reach_gateway::oauth::client_names(&rows).get(&record.principal)
                {
                    facts.insert("ai_client".into(), json!(client));
                }
            }
        }
        facts
    }
}

#[test]
fn local_tile_name_keeps_unicode_and_omits_the_address() {
    let data = json!({"source_title":"A/B: 日本","captured_at":"2025-01-01T18:00:00Z","tile":{"index":1,"total_tiles":5},"source_url":"https://example.test/?secret=abc"});
    assert_eq!(
        capture_name("App", "Asia/Seoul", data.as_object().unwrap()),
        "App - AB 日本 - 2025-01-02 030000 - 2 of 5.png"
    );
}

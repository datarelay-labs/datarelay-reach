//! How to connect an AI client, step by step, for somebody who does it for the first time. The pictures are drawn here: they show
//! where a field stands, and are no pictures of the client's own pages.
use super::*;

/// One drawn window: its title, the fields with what goes into them, and the button to press.
struct Picture {
    title: &'static str,
    fields: &'static [(&'static str, &'static str)],
    button: &'static str,
}
struct Step {
    title: &'static str,
    text: &'static str,
    picture: Option<Picture>,
}
struct Guide {
    client: &'static str,
    start: &'static str,
    steps: &'static [Step],
    refresh: &'static str,
}

const ADDRESS: &str = "{address}";
const APPROVE: Step = Step {
    title: "Sign in to Reach and approve",
    text: "A Reach page opens. Sign in with your own Reach account and approve the connection. Never type this password into a chat.",
    picture: Some(Picture {
        title: "DataRelay Reach",
        fields: &[("Username", "your Reach username"), ("Password", "your Reach password")],
        button: "Approve",
    }),
};

const CHATGPT: Guide = Guide {
    client: "ChatGPT",
    start: "On the ChatGPT website open Settings, then Apps (it may be called Plugins or Connectors). Creating your own app can need Developer mode, or an administrator of your workspace.",
    steps: &[
        Step {
            title: "Add a new app",
            text: "Choose Create, or the + button and Add custom MCP server. Enter a name, paste the Reach address and choose OAuth.",
            picture: Some(Picture {
                title: "New app",
                fields: &[("Name", "Reach"), ("MCP server URL", ADDRESS), ("Authentication", "OAuth")],
                button: "Create",
            }),
        },
        APPROVE,
        Step {
            title: "Check the tools and finish",
            text: "ChatGPT lists the tools of Reach. Confirm the notice about custom apps when you trust this Reach, then install or save the app.",
            picture: None,
        },
        Step {
            title: "Use it in a new chat",
            text: "Open a new chat, choose the Reach app with + or @, and write: Open a Work in Reach and tell me which applications I have.",
            picture: None,
        },
    ],
    refresh: "After an update of Reach open the app in the settings and choose Refresh (or Scan tools), then start a new chat.",
};

const CLAUDE: Guide = Guide {
    client: "Claude",
    start: "On the Claude website open Settings, then Connectors. In a team an administrator may have to add the connector first.",
    steps: &[
        Step {
            title: "Add a custom connector",
            text: "Choose Add custom connector. Enter a name and paste the Reach address. Leave the advanced settings empty.",
            picture: Some(Picture {
                title: "Add custom connector",
                fields: &[("Name", "Reach"), ("Remote MCP server URL", ADDRESS)],
                button: "Add",
            }),
        },
        Step {
            title: "Connect",
            text: "Find Reach in the list of connectors and choose Connect.",
            picture: None,
        },
        APPROVE,
        Step {
            title: "Use it in a new chat",
            text: "Open a new chat, see that Reach is switched on under the tools button, and write: Open a Work in Reach and tell me which applications I have.",
            picture: None,
        },
    ],
    refresh: "After an update of Reach start a new chat. If a tool is still missing, disconnect Reach under Connectors and connect it again.",
};

/// Letters of a drawing are cut, never what stands in the text beside it.
fn cut(text: &str) -> String {
    if text.chars().count() > 44 {
        text.chars().take(43).chain(['…']).collect()
    } else {
        text.to_owned()
    }
}

fn draw(picture: &Picture, address: &str) -> String {
    let height = 96 + picture.fields.len() * 56;
    let mut out = format!(
        r##"<svg class="reach-drawing" viewBox="0 0 420 {height}" role="img" aria-label="Drawing: {}"><rect x="1" y="1" width="418" height="{}" rx="10" fill="none" stroke="currentColor" stroke-opacity=".35"/><text x="20" y="30" font-size="15" font-weight="600" fill="currentColor">{}</text>"##,
        escape(picture.title),
        height - 2,
        escape(picture.title)
    );
    for (i, (label, value)) in picture.fields.iter().enumerate() {
        let y = 52 + i * 56;
        out.push_str(&format!(
            r##"<text x="20" y="{}" font-size="12" fill="currentColor" fill-opacity=".75">{}</text><rect x="20" y="{}" width="380" height="28" rx="6" fill="none" stroke="currentColor" stroke-opacity=".5"/><text x="30" y="{}" font-size="13" fill="currentColor">{}</text>"##,
            y,
            escape(label),
            y + 7,
            y + 26,
            escape(&cut(&value.replace(ADDRESS, address)))
        ));
    }
    let y = height - 40;
    out.push_str(&format!(
        r##"<rect x="300" y="{y}" width="100" height="28" rx="6" fill="#2f6fed"/><text x="350" y="{}" font-size="13" text-anchor="middle" fill="#ffffff">{}</text></svg>"##,
        y + 19,
        escape(picture.button)
    ));
    out
}

fn write(guide: &Guide, address: &str) -> String {
    let steps: String = guide
        .steps
        .iter()
        .map(|step| {
            format!(
                "<li><h3>{}</h3><p>{}</p>{}</li>",
                escape(step.title),
                escape(step.text),
                step.picture
                    .as_ref()
                    .map_or_else(String::new, |p| draw(p, address))
            )
        })
        .collect();
    format!(
        "<main><h1>Connect {client}</h1><p>{start}</p><p>Your Reach address:</p><p><code>{address}</code></p><ol class=\"reach-guide\">{steps}</ol><h2>After an update</h2><p>{refresh}</p><h2>If it does not work</h2><ul><li>Paste the whole address, with https:// and /mcp.</li><li>Choose OAuth. Reach has no API key.</li><li>A connection you do not use any more can be ended under AI clients in Reach.</li></ul><p>The drawings show what to enter, not how {client} looks. Names of its menus can differ.</p><p><a href=\"{PREFIX}/portal/clients\">Back to AI clients</a></p></main>",
        client = guide.client,
        start = escape(guide.start),
        address = escape(address),
        refresh = escape(guide.refresh),
    )
}

pub(super) async fn page(State(c): State<Console>, Path(client): Path<String>) -> Response {
    let guide = match client.as_str() {
        "chatgpt" => &CHATGPT,
        "claude" => &CLAUDE,
        _ => return failure("DENIED"),
    };
    let html = write(guide, &format!("{}/mcp", c.auth.config.origin));
    Model::public("docs", &format!("Connect {}", guide.client), &html).render(StatusCode::OK, html)
}

#[test]
fn a_guide_names_the_whole_address_and_asks_for_no_secret() {
    let address = "https://reach.example.invalid/mcp";
    for guide in [&CHATGPT, &CLAUDE] {
        let html = write(guide, address);
        assert!(html.contains(&format!("<code>{address}</code>")));
        assert!(html.contains("OAuth") && html.contains("After an update"));
        assert!(!html.contains(ADDRESS) && !html.contains("<img") && !html.contains(" style="));
        assert_eq!(html.matches("<svg").count(), html.matches("</svg>").count());
    }
    assert!(write(&CLAUDE, "https://<x>/mcp").contains("&lt;x&gt;"));
}

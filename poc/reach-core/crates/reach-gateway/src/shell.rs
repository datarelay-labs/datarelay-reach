//! The one look of the pages Reach shows outside the portal: the approval of an AI client, the sign-in to a site or a desktop
//! and what came of it. Each says which Reach it is, for which target and which account, how things stand and what comes next.
use crate::member::console::escape;

pub(crate) const CSS: &str = include_str!("shell.css");
pub(crate) const CSS_PATH: &str = "/native-login/member/assets/reach-page.css";
/// What a page needs beyond `default-src 'none'`: its own style sheet and icon.
pub(crate) const LOOK: &str = "; style-src 'self'; img-src 'self'";

/// A page around `body`, which starts with its `<h1>`; `<meta>` elements before it go into the head. The title is the heading's.
pub(crate) fn document(body: &str) -> String {
    framed(body, "")
}

/// A page whose content uses the whole width, as a desktop does.
pub(crate) fn wide(body: &str) -> String {
    framed(body, " class=\"wide\"")
}

fn framed(body: &str, class: &str) -> String {
    let (mut head, mut rest) = (String::new(), body);
    while let Some(end) = rest
        .strip_prefix("<meta ")
        .and_then(|_| rest.find('>'))
        .map(|at| at + 1)
    {
        head.push_str(&rest[..end]);
        rest = &rest[end..];
    }
    let heading = rest
        .split_once("<h1")
        .and_then(|(_, after)| after.split_once('>'))
        .and_then(|(_, after)| after.split_once("</h1>"))
        .map_or("", |(text, _)| text);
    let title = if heading.is_empty() {
        "DataRelay Reach".to_owned()
    } else {
        format!("{heading} \u{2013} DataRelay Reach")
    };
    // The brand holds the icon's link and the logo.
    let brand = crate::viewer::brand();
    let (icon, logo) = brand
        .split_once('>')
        .map_or(("", brand), |(link, logo)| (link, logo));
    format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{head}<title>{title}</title>{icon}><link rel=\"stylesheet\" href=\"{CSS_PATH}\"></head><body><header class=\"bar\">{logo}<span>DataRelay Reach</span></header><main{class}>{rest}</main></body></html>")
}

/// What the page is about, as names and values. Values are escaped here.
pub(crate) fn facts(rows: &[(&str, &str)]) -> String {
    let rows: String = rows
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("<dt>{name}</dt><dd>{}</dd>", escape(value)))
        .collect();
    format!("<dl>{rows}</dl>")
}

/// What the person does now.
pub(crate) fn next(text: &str) -> String {
    format!("<p class=\"next\"><strong>Next:</strong> {text}</p>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_names_the_product_and_what_it_is_about() {
        let page = document(&format!(
            "<meta name=\"referrer\" content=\"strict-origin\"><h1 id=\"name\">Desk &amp; co</h1>{}{}",
            facts(&[("Target", "a<b"), ("Account", "")]),
            next("Go back.")
        ));
        assert!(page.contains("<title>Desk &amp; co \u{2013} DataRelay Reach</title>"));
        let (head, body) = page.split_once("</head>").unwrap();
        assert!(head.contains("name=\"referrer\"") && !body.contains("<meta"));
        assert!(head.contains("rel=\"icon\"") && head.contains(CSS_PATH));
        assert_eq!(page.matches("<svg").count(), 1);
        assert!(
            body.contains("<dt>Target</dt><dd>a&lt;b</dd></dl>"),
            "{body}"
        );
        assert!(wide("<h1>x</h1>").contains("<main class=\"wide\"><h1>x</h1></main>"));
    }
}

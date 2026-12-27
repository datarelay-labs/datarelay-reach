//! The page of a person's own portal sign-ins, and what ends one of them, all of them, or everything they have open.
use super::*;
use crate::member::sign_in::NOT_RECORDED;

pub(super) const PAGE: &str = "sign-ins";
const INTRO: &str = "Browsers signed in to Reach as you. Connecting an AI client or opening Work uses the sign-in you have and does not add one.";
const END: &str = "Ends this sign-in only. Open Work, AI connections, target sign-ins and your other browsers stay.";
const END_ALL: &str = "Ends your Reach sign-in on every browser, this one too. Open Work, AI connections, saved target sign-ins and evidence stay.";
const ERASE: &str = "Ends all your open Work and desktop sessions, closes their browsers without a final save, and deletes your saved target sign-ins and kept evidence files. Registrations, AI connections and your Reach sign-ins stay.";
/// Said the same way here, in the operations guide and in the tests.
const EFFECTS: [&str; 5] = [
    "Sign out · ends the Reach sign-in of one browser.",
    "Revoke an AI connection · ends that connection, the calls it is making and the Work it opened.",
    "End Work · closes the browsers and desktops of that Work.",
    "Disconnect an application · signs you out of that target and forgets its saved sign-in.",
    "None of these ends anything of another member, and none ends more than it names.",
];

fn form(op: &str, label: &str, id: &str, note: &str, confirm: &str) -> Post {
    let mut post = Post::new("portal", label)
        .field("id", id)
        .field("generation", "0")
        .field("work", "")
        .field("site", "")
        .field("action", op)
        .confirmed(confirm);
    post.note = Some(note.into());
    post.danger();
    post
}

pub(super) fn page(
    c: &Console,
    headers: &HeaderMap,
    model: &mut Model,
) -> portal::ResultOf<String> {
    let rows = c.auth.sign_ins(headers).ok_or("EXPIRED")?;
    let mut out = format!("<h1>Sign-ins</h1><p>{INTRO}</p>");
    let mut card = |title: &str, name: &str, lines: Vec<String>, post: Option<Post>, mark| {
        out.push_str(&format!("<article><h2>{}</h2>", escape(title)));
        for line in &lines {
            out.push_str(&format!("<p>{}</p>", escape(line)))
        }
        if let Some(post) = &post {
            out.push_str(&post.team_html())
        }
        out.push_str("</article>");
        let mut block = Block::new(name, lines, post.into_iter().collect());
        block.auth = mark;
        model.card(None, title, vec![block]);
    };
    for row in rows {
        let date = crate::sites::iso_date;
        let lines = vec![
            format!(
                "Signed in {} · Last used {}",
                date(row.since),
                date(row.used)
            ),
            format!("Ends {} unless you use it before", date(row.expires)),
        ];
        let (post, mark) = if row.current {
            let mut post = Post::new("logout", "Sign out");
            post.note = Some(connection::LOGOUT.into());
            (post, Some("This browser".to_owned()))
        } else {
            let id = row.id.to_string();
            let post = form("signin_end", "Sign out", &id, END, "Sign out this browser");
            (post, None)
        };
        card(&row.device, "Sign-in", lines, Some(post), mark);
    }
    card(
        "All your browsers",
        "Sign-in",
        vec![],
        Some(form(
            "signin_end_all",
            "Sign out everywhere",
            "",
            END_ALL,
            "Sign out every browser",
        )),
        None,
    );
    card(
        "Everything you have open",
        "Work and targets",
        vec![],
        Some(form(
            "workspace_erase",
            "Close everything and forget target sign-ins",
            "",
            ERASE,
            "End all my Work and delete what is kept",
        )),
        None,
    );
    card(
        "What each action ends",
        "Reference",
        EFFECTS.map(str::to_owned).to_vec(),
        None,
        None,
    );
    Ok(out)
}

/// The sign-out holds, but a restart before it is written would undo it.
fn unrecorded(cookie: Option<HeaderValue>) -> Response {
    let reply = html(
        StatusCode::SERVICE_UNAVAILABLE,
        format!("<h1>Signed out, not recorded yet</h1><p>The sign-in ended. Reach could not write that down and tries again every minute. If Reach restarts before it succeeds, look at your sign-ins again.</p><a href=\"{PREFIX}/portal/{PAGE}\">Sign-ins</a>"),
        false,
    );
    match cookie {
        Some(cookie) => set_cookie(reply, cookie),
        None => reply,
    }
}

pub(super) fn ended(result: Result<(), &'static str>, location: &str) -> Response {
    match result {
        Ok(()) => set_cookie(redirect(location, true), MemberAuth::clear_cookie()),
        Err(NOT_RECORDED) => unrecorded(Some(MemberAuth::clear_cookie())),
        Err(_) => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Runs what writes the state away from the threads that answer everybody else.
pub(super) async fn apart<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok()
}

pub(super) async fn write(
    c: &Console,
    headers: &HeaderMap,
    actor: &portal::Actor,
    cookie: HeaderValue,
    fields: &HashMap<String, String>,
) -> Response {
    let action = fields.get("action").map(String::as_str);
    if fields.get("confirm").is_none_or(|value| value != "yes") {
        return status(StatusCode::BAD_REQUEST);
    }
    let (auth, own) = (c.auth.clone(), headers.clone());
    let home = format!("{PREFIX}/");
    match action {
        Some("signin_end") => {
            let Some(id) = fields.get("id").and_then(|id| id.parse().ok()) else {
                return status(StatusCode::BAD_REQUEST);
            };
            let this = c
                .auth
                .sign_ins(headers)
                .is_some_and(|rows| rows.iter().any(|row| row.current && row.id == id));
            let result = apart(move || auth.end_sign_in(&own, id)).await;
            match result {
                Some(Ok(_)) if this => ended(Ok(()), &home),
                // One that ended meanwhile is what was asked for.
                Some(Ok(_)) => {
                    set_cookie(redirect(&format!("{PREFIX}/portal/{PAGE}"), true), cookie)
                }
                Some(Err(NOT_RECORDED)) => unrecorded(this.then(MemberAuth::clear_cookie)),
                _ => status(StatusCode::SERVICE_UNAVAILABLE),
            }
        }
        Some("signin_end_all") => {
            let result = apart(move || auth.logout_everywhere(&own)).await;
            ended(
                result.map_or(Err("Unavailable"), |done| done.map(|_| ())),
                &home,
            )
        }
        Some("workspace_erase") => {
            let keys = c.auth.global_keys(&actor.member);
            c.pending
                .lock()
                .unwrap()
                .retain(|entry| !keys.contains(&entry.member));
            let mut clean = true;
            for key in keys {
                clean &= c.revoke_member(&key).await;
            }
            if !clean {
                return set_cookie(
                    html(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("<h1>Not everything could be closed</h1><p>Some of your Work, saved sign-ins or files may still be there. Look at Sessions and Evidence, then try again.</p><a href=\"{PREFIX}/portal/sessions\">Sessions</a>"),
                        false,
                    ),
                    cookie,
                );
            }
            set_cookie(redirect(&format!("{PREFIX}/portal/sessions"), true), cookie)
        }
        _ => status(StatusCode::BAD_REQUEST),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::member::Config;
    use portal::{Action, Actor, Chunk, File, Portal, ResultOf, Scope, Summary};
    use tower::ServiceExt;

    const ORIGIN: &str = "https://fixture.invalid";
    #[derive(Default)]
    struct Fixture {
        erased: Mutex<Vec<String>>,
    }
    impl Workspace for Fixture {
        fn revoke<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
            self.erased.lock().unwrap().push(member.into());
            Box::pin(async { true })
        }
    }
    impl Portal for Fixture {
        fn summary<'a>(&'a self, _: &'a Actor) -> BoxFuture<'a, ResultOf<Summary>> {
            Box::pin(async { Ok(Summary::default()) })
        }
        fn files<'a>(&'a self, _: &'a Actor) -> BoxFuture<'a, ResultOf<Vec<File>>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn act<'a>(&'a self, _: &'a Actor, _: Action) -> BoxFuture<'a, ResultOf<()>> {
            panic!("unexpected act")
        }
        fn desktop_login<'a>(
            &'a self,
            _: &'a Actor,
            _: &'a Scope,
        ) -> BoxFuture<'a, ResultOf<String>> {
            panic!("unexpected login")
        }
        fn acquire<'a>(
            &'a self,
            _: &'a Actor,
            _: &'a Scope,
            _: u64,
        ) -> BoxFuture<'a, ResultOf<Chunk>> {
            panic!("unexpected file")
        }
    }

    struct Person<'a> {
        app: &'a Router,
        agent: &'static str,
        cookie: Option<String>,
    }
    impl Person<'_> {
        async fn send(&mut self, method: &str, path: &str, body: &str) -> Response {
            let mut request = Request::builder()
                .method(method)
                .uri(format!("{PREFIX}{path}"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::USER_AGENT, self.agent)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(cookie) = &self.cookie {
                request = request.header(header::COOKIE, cookie);
            }
            let reply = self
                .app
                .clone()
                .oneshot(request.body(Body::from(body.to_owned())).unwrap())
                .await
                .unwrap();
            for set in reply.headers().get_all(header::SET_COOKIE) {
                let set = set.to_str().unwrap();
                self.cookie =
                    (!set.contains("Max-Age=0")).then(|| set.split(';').next().unwrap().into());
            }
            reply
        }
        async fn sign_in(&mut self) {
            let code = "fixture".repeat(8);
            let reply = self
                .send("POST", "/session", &format!("member=alice&password={code}"))
                .await;
            assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        }
        async fn model(&mut self) -> serde_json::Value {
            let reply = self.send("GET", "/portal/sign-ins", "").await;
            assert_eq!(reply.status(), StatusCode::OK);
            model::check_page(reply, PAGE, "alice").await
        }
        async fn model_of(&mut self, who: &str) -> serde_json::Value {
            let reply = self.send("GET", "/portal/sign-ins", "").await;
            assert_eq!(reply.status(), StatusCode::OK);
            model::check_page(reply, PAGE, who).await
        }
    }
    fn body(op: &str, id: &str) -> String {
        format!("id={id}&generation=0&work=&site=&action={op}&confirm=yes")
    }
    fn setup() -> (Arc<Fixture>, Router) {
        let auth = MemberAuth::new(
            Config::new(ORIGIN.into()),
            &[MemberRecord {
                id: "alice".into(),
                code_hash: crate::member::hash_invitation(&"fixture".repeat(8)).unwrap(),
            }],
        )
        .unwrap();
        let fixture = Arc::new(Fixture::default());
        let app = Console::new(auth, fixture.clone(), 1000, 1, 1)
            .unwrap()
            .with_portal(fixture.clone())
            .router();
        (fixture, app)
    }

    #[tokio::test]
    async fn a_person_sees_their_sign_ins_and_ends_one_or_all_and_erases_only_when_asked() {
        let (fixture, app) = setup();
        let person = |agent| Person {
            app: &app,
            agent,
            cookie: None,
        };
        let mut desk = person("Mozilla/5.0 (Windows NT 10.0) Chrome/140.0.0.0 Safari/537.36");
        let mut phone = person("Mozilla/5.0 (iPhone; CPU iPhone OS 26_0) Safari/604.1");
        let mut tablet = person("Mozilla/5.0 (iPad; CPU OS 26_0) Safari/604.1");
        for browser in [&mut desk, &mut phone, &mut tablet] {
            browser.sign_in().await;
            // Again on the same browser: still one.
            browser.sign_in().await;
        }
        let shown = desk.model().await;
        let cards = shown["cards"].as_array().unwrap();
        assert_eq!(cards.len(), 3 + 3);
        assert_eq!(cards[0]["title"], "Chrome on Windows");
        assert_eq!(cards[0]["sections"][0]["auth"], "This browser");
        assert_eq!(
            cards[0]["sections"][0]["forms"][0]["action"],
            format!("{PREFIX}/logout")
        );
        let of = |title: &str| {
            let card = cards.iter().find(|card| card["title"] == title).unwrap();
            let form = &card["sections"][0]["forms"][0];
            assert_eq!(form["confirm"]["name"], "confirm");
            form["fields"][0]["value"].as_str().unwrap().to_owned()
        };
        let id = of("Safari on iPhone");

        let reply = desk
            .send(
                "POST",
                "/portal",
                &body("signin_end", &id).replace("yes", "no"),
            )
            .await;
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
        let reply = desk.send("POST", "/portal", &body("signin_end", &id)).await;
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            reply.headers()[header::LOCATION],
            format!("{PREFIX}/portal/sign-ins")
        );
        // The phone is told why, and can sign in from the page that says so.
        let reply = phone.send("GET", "/portal/overview", "").await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        let told = model::check_page(reply, "login", "sign-in-ended").await;
        assert!(told["notice"]["text"]
            .as_str()
            .unwrap()
            .contains("signed out from another of your browsers"));
        assert!(told["login"].is_object());
        assert_eq!(
            tablet.model().await["cards"][1]["title"],
            "Chrome on Windows"
        );
        assert!(fixture.erased.lock().unwrap().is_empty());

        // Everything open goes without anybody being signed out, and the other way round.
        let reply = desk
            .send("POST", "/portal", &body("workspace_erase", ""))
            .await;
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert_eq!(*fixture.erased.lock().unwrap(), ["alice"]);
        tablet.model().await;
        let reply = desk
            .send("POST", "/portal", &body("signin_end_all", ""))
            .await;
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert!(desk.cookie.is_none());
        let reply = tablet.send("GET", "/portal/overview", "").await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(fixture.erased.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn each_refused_sign_in_says_what_is_wrong_and_keeps_where_the_person_was_going() {
        let (_, app) = setup();
        let mut person = Person {
            app: &app,
            agent: "",
            cookie: None,
        };
        let going = format!("resume={}&member=alice", "r".repeat(43));
        for _ in 0..5 {
            let reply = person
                .send("POST", "/session", &format!("{going}&password=no"))
                .await;
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        }
        let code = "fixture".repeat(8);
        let reply = person
            .send("POST", "/session", &format!("{going}&password={code}"))
            .await;
        assert_eq!(reply.status(), StatusCode::TOO_MANY_REQUESTS);
        let wait = reply.headers()[header::RETRY_AFTER].to_str().unwrap();
        let wait: u64 = wait.parse().unwrap();
        assert!((1..=60).contains(&wait));
        let bytes = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
        let page = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(page.contains("Sign-in paused") && page.contains(&format!("{wait} seconds")));
        assert!(page.contains(&format!("name=\"resume\" value=\"{}\"", "r".repeat(43))));
        assert!(!page.contains("Too many attempts") && !page.contains(&code));
    }

    /// The whole way through the pages: the app is set up, the next browser is asked for a code, and where the person was
    /// going is kept until the code is right.
    #[tokio::test]
    async fn a_browser_is_signed_in_after_the_password_and_the_code_and_goes_where_it_was_going() {
        use crate::member::accounts::{Change, Draft, Grade};
        let root = std::env::temp_dir().join(format!("reach-factor-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut config = Config::new(ORIGIN.into());
        config.passwords = true;
        let auth = MemberAuth::new(config, &[]).unwrap();
        auth.seal_factors_with(&[7; 32]);
        auth.attach(reach_state::StateStore::open(root.join("metadata")).unwrap())
            .unwrap();
        auth.operate_account(&Change::CreateTeam("lab".into()), None)
            .unwrap();
        let draft = Draft {
            id: "uma".into(),
            team: Some("lab".into()),
            grade: Grade::Member,
            disabled: false,
            engines_off: vec![],
            desktops: None,
        };
        auth.operate_account(&Change::Create(draft), Some("given-by-somebody"))
            .unwrap();
        let fixture = Arc::new(Fixture::default());
        let app = Console::new(auth.clone(), fixture.clone(), 1000, 1, 1)
            .unwrap()
            .with_portal(fixture)
            .router();
        let mut desk = Person {
            app: &app,
            agent: "desk",
            cookie: None,
        };
        let given = "member=uma&password=given-by-somebody";
        assert_eq!(
            desk.send("POST", "/session", given).await.status(),
            StatusCode::SEE_OTHER
        );
        let choice = "current=given-by-somebody&new=only-they-know-it&again=only-they-know-it";
        assert_eq!(
            desk.send("POST", "/password", choice).await.status(),
            StatusCode::SEE_OTHER
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
        let cookie = desk.cookie.clone().unwrap();
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        let shown = auth.start_factor(&headers, "only-they-know-it").unwrap();
        let now = auth.clock_ms();
        let code = crate::member::mfa::code_of(&shown.secret, now);
        let (codes, _) = auth.confirm_factor(&headers, &code).unwrap();

        let mut phone = Person {
            app: &app,
            agent: "phone",
            cookie: None,
        };
        let resume = "r".repeat(43);
        let reply = phone
            .send(
                "POST",
                "/session",
                &format!("resume={resume}&member=uma&password=only-they-know-it"),
            )
            .await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert!(phone.cookie.is_none());
        let page = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
        let page = String::from_utf8(page.to_vec()).unwrap();
        let attempt = page.split("name=\"attempt\" value=\"").nth(1).unwrap()[..43].to_owned();
        let data = page.split("id=\"reach-model\">").nth(1).unwrap();
        assert!(!data.contains(&attempt) && data.contains("\"page\":\"factor\""));
        assert!(page.contains(&format!("name=\"resume\" value=\"{resume}\"")));
        let send = |method: &str, code: &str| {
            format!("resume={resume}&attempt={attempt}&member=uma&method={method}&code={code}")
        };
        let reply = phone
            .send("POST", "/session/code", &send("totp", &code))
            .await;
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        let page = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
        let page = String::from_utf8(page.to_vec()).unwrap();
        assert!(page.contains("Not signed in") && page.contains(&attempt));
        let reply = phone
            .send("POST", "/session/code", &send("sms", &codes[0]))
            .await;
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        let right = send("recovery_code", &codes[0]);
        let reply = phone.send("POST", "/session/code", &right).await;
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            reply.headers()[header::LOCATION],
            format!("{PREFIX}/?resume={resume}")
        );
        assert!(phone.cookie.is_some());
        phone.model_of("uma").await;
        // Going back in the browser and sending it again starts from the password.
        phone.cookie = None;
        let reply = phone.send("POST", "/session/code", &right).await;
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        assert!(phone.cookie.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
}

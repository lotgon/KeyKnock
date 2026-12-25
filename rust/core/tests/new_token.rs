//! New tokens. The programs that make and copy them are scripts here, and every token is made up.

mod common;

use common::*;
use keyknock_core::*;
use reqwest::Method;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;
use zeroize::Zeroizing;

const TOKEN: &str = "sk-ant-oat01-fake0fake1fake2fake3fake4fake5fake6fake7fake8fake9fake0fake1fake2fake3fake4fake5fake6fake7fakeAA";

/// A store whose KeyKnock runs these scripts instead of Claude Code and GitHub CLI.
async fn store_with(claude: &str, gh: &str) -> Store {
    let mut store = Store::new(20).await;
    let script = |name: &str, text: &str| -> PathBuf {
        let file = store.root.join(if cfg!(windows) { format!("{name}.cmd") } else { name.into() });
        std::fs::write(&file, if cfg!(windows) { format!("@echo off\r\n{}\r\n", text.replace('\n', "\r\n")) } else { format!("#!/bin/sh\n{text}\n") }).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        file
    };
    let programs = (script("claude", claude), script("gh", gh));
    (store.settings.claude_path, store.settings.gh_path) = (Some(programs.0), Some(programs.1));
    store
}

fn claude() -> String {
    format!("echo Opening browser to sign in\necho Your OAuth token:\necho {TOKEN}\necho Store this token securely.")
}

/// `set`: what "gh secret set" does. "gh secret list" always knows OTHER.
fn gh(set: &str) -> String {
    if cfg!(windows) {
        format!("cd /d \"%~dp0\"\necho %* >> args.txt\nif \"%2\"==\"list\" (\necho OTHER\nexit /b 0\n)\n{set}")
    } else {
        format!("cd \"$(dirname \"$0\")\"\necho \"$@\" >> args.txt\nif [ \"$2\" = list ]; then echo OTHER; exit 0; fi\n{set}")
    }
}

const KEEP: &str = if cfg!(windows) { "findstr \"^\" > sent.txt" } else { "cat > sent.txt" };
const FAIL: &str = "echo no rights 1>&2\nexit 1";
const HANG: &str = if cfg!(windows) { "echo Opening browser\nping -n 60 127.0.0.1 > nul" } else { "echo Opening browser\nsleep 60" };

fn order() -> Order {
    Order { client: setup::DEFAULT_CLIENT.into(), why: "review".into(), program: "kk new".into(), folder: "/work".into() }
}

fn wanted(kind: TokenKind, github: Option<&str>) -> NewToken {
    let github = github.map(|name| GitHubSecret { repository: "acme/shop".into(), name: name.into() });
    NewToken { kind, record: "claude/personal/oauthToken".into(), github, about: "Claude <personal>".into() }
}

fn yes(store: &Store, record: &str, value: &str) {
    *store.owner.token.lock().unwrap() = Some((record.into(), value.into()));
}

fn made(record: &str) -> TokenOutcome {
    TokenOutcome::Made { record: record.into(), not_copied: None, not_described: None }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_goes_into_the_store_and_then_to_github() {
    if no_bao() {
        return;
    }
    let store = store_with(&claude(), &gh(KEEP)).await;
    let host = store.start().await;
    let door = Door::new(&store.data).unwrap();
    let page = store.page(&host).await;
    write(&page, "acme/jira", "fake-1").await;
    let about = async |record: &str| page.get(&format!("secrets/subkeys/{record}")).await.unwrap()["data"]["metadata"]["custom_metadata"]["description"].clone();

    // the owner chooses another record than the program
    yes(&store, "claude/business/oauthToken", "");
    assert_eq!(made("claude/business/oauthToken"), door.new_token(&order(), &wanted(TokenKind::Claude, Some("CLAUDE_TOKEN"))).await.unwrap());
    let asked = store.owner.tokens.lock().unwrap().remove(0);
    assert!(asked.maker.contains("claude"), "{asked:?}");
    assert_eq!((vec!["acme/jira".to_owned()], false), (asked.records, asked.replaces_copy));
    assert_eq!(Stage::Made { record: "claude/business/oauthToken".into(), not_copied: None, not_described: None }, *asked.stage.borrow());
    assert_eq!(TOKEN, read(&page, "claude/business/oauthToken").await);
    assert_eq!("Claude <personal>", about("claude/business/oauthToken").await);
    assert_eq!("404", read(&page, "claude/personal/oauthToken").await);
    assert_eq!("GitHub secret CLAUDE_TOKEN of acme/shop", read(&page, "claude/business/oauthToken#copied_to").await);

    // GitHub CLI got the value on its input, exactly, and nobody could see it among the arguments
    assert_eq!(TOKEN, std::fs::read_to_string(store.root.join("sent.txt")).unwrap().trim_end());
    let args = std::fs::read_to_string(store.root.join("args.txt")).unwrap();
    assert!(args.contains("secret set CLAUDE_TOKEN --app actions --repo github.com/acme/shop") && !args.contains("sk-ant"), "{args}");

    // the history tells about every step, the copy too, and has no value
    let lines: Vec<_> = all_lines(&host).into_iter().rev().filter(|e| e.program.starts_with("kk new") || e.program.starts_with("copy")).map(|e| (e.kind, e.secret)).collect();
    let line = |kind, secret: &str| (kind, secret.to_owned());
    let business = "claude/business/oauthToken";
    let expected = [
        line(AccessKind::AskChange, "claude/personal/oauthToken"),
        line(AccessKind::Allowed, business),
        line(AccessKind::Write, business),
        line(AccessKind::Write, "claude/business/oauthToken (description)"),
        line(AccessKind::Read, business),
        line(AccessKind::Write, business),
    ];
    assert_eq!(expected, *lines);
    assert!(!std::fs::read_to_string(store.data.history_file()).unwrap().contains("sk-ant"));

    // a description that is there stays, and the program hears of it
    page.post("secrets/metadata/claude/business/oauthToken", json!({ "custom_metadata": { "description": "Of the owner" } })).await.unwrap();
    yes(&store, business, "");
    let outcome = door.new_token(&order(), &wanted(TokenKind::Claude, None)).await.unwrap();
    assert!(matches!(&outcome, TokenOutcome::Made { not_described: Some(problem), .. } if problem.contains("already")), "{outcome:?}");
    assert!(matches!(&*store.owner.tokens.lock().unwrap().remove(0).stage.borrow(), Stage::Made { not_described: Some(_), .. }));
    assert_eq!("Of the owner", about(business).await);
    let policy = page.get("sys/policies/acl/keyknock-tray").await.unwrap()["data"]["policy"].as_str().unwrap().to_owned();
    let less: Vec<_> = policy.lines().filter(|line| !line.contains("secrets/metadata/")).collect();
    page.must(Method::PUT, "sys/policies/acl/keyknock-tray", Some(&json!({ "policy": less.join("\n") }))).await.unwrap();
    yes(&store, "codex/other", "fake-other");
    let outcome = door.new_token(&order(), &wanted(TokenKind::Codex, None)).await.unwrap();
    assert!(matches!(&outcome, TokenOutcome::Made { not_described: Some(problem), .. } if problem.contains("403") || problem.contains("denied")), "{outcome:?}");
    assert_eq!("fake-other", read(&page, "codex/other").await);
    page.must(Method::PUT, "sys/policies/acl/keyknock-tray", Some(&json!({ "policy": policy }))).await.unwrap();
    page.post("secrets/metadata/claude/business/oauthToken", json!({ "custom_metadata": {} })).await.unwrap();
    store.owner.tokens.lock().unwrap().clear();

    // once more, into the same record; and a pasted one
    yes(&store, business, "");
    assert_eq!(made(business), door.new_token(&order(), &wanted(TokenKind::Claude, Some("other"))).await.unwrap());
    let asked = store.owner.tokens.lock().unwrap().remove(0);
    assert!(asked.replaces_copy && asked.copier.contains("gh"), "{asked:?}");
    // and without a copy: the note is not about this token any more
    yes(&store, business, "");
    assert_eq!(made(business), door.new_token(&order(), &wanted(TokenKind::Claude, None)).await.unwrap());
    assert_eq!("nowhere", read(&page, "claude/business/oauthToken#copied_to").await);
    store.owner.tokens.lock().unwrap().clear();
    yes(&store, "codex/oauthToken", "fake-codex");
    assert_eq!(made("codex/oauthToken"), door.new_token(&order(), &wanted(TokenKind::Codex, None)).await.unwrap());
    assert_eq!(("fake-codex".into(), ""), (read(&page, "codex/oauthToken").await, &*store.owner.tokens.lock().unwrap()[0].maker));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_yes_there_is_no_token() {
    if no_bao() {
        return;
    }
    let store = store_with(HANG, &gh(FAIL)).await;
    let host = store.start().await;
    let door = Door::new(&store.data).unwrap();
    let page = store.page(&host).await;
    let claude = wanted(TokenKind::Claude, None);
    assert_eq!(TokenOutcome::Refused(AccessKind::Denied), door.new_token(&order(), &claude).await.unwrap());
    assert_eq!(Stage::Asking, *store.owner.tokens.lock().unwrap().remove(0).stage.borrow());

    // what makes no sense is refused without a question
    for (record, github) in [("claude/", None), ("claude/x", Some("--body"))] {
        let bad = NewToken { record: record.into(), ..wanted(TokenKind::Claude, github) };
        assert!(matches!(door.new_token(&order(), &bad).await, Err(Error::BadInput(_))), "{bad:?}");
    }
    assert!(store.owner.tokens.lock().unwrap().is_empty());

    // stopped while the browser is open; others are not held up meanwhile
    yes(&store, &claude.record, "");
    let (owner, asker) = (store.owner.clone(), Door::new(&store.data).unwrap());
    let waiting = tokio::spawn(async move { asker.new_token(&order(), &claude).await });
    let asked = loop {
        if let Some(asked) = owner.tokens.lock().unwrap().pop() {
            break asked;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    asked.stage.clone().wait_for(|stage| *stage == Stage::Browser).await.unwrap();
    owner.change.lock().unwrap().replace(true);
    door.change(&order(), &[Change::AskAdd("*/prod-*".into())]).await.unwrap();
    asked.stop.cancel();
    let outcome = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("it ends at once").unwrap();
    assert_eq!(TokenOutcome::Refused(AccessKind::Denied), outcome.unwrap());
    assert_eq!("404", read(&page, "claude/personal/oauthToken").await);

    // GitHub does not take it: the token is saved all the same
    yes(&store, "codex/oauthToken", "fake-codex");
    let outcome = door.new_token(&order(), &wanted(TokenKind::Codex, Some("CODEX"))).await.unwrap();
    assert_eq!(TokenOutcome::Made { record: "codex/oauthToken".into(), not_copied: Some("GitHub CLI says: no rights".into()), not_described: None }, outcome);
    assert_eq!(("fake-codex".into(), "no value".into()), (read(&page, "codex/oauthToken").await, read(&page, "codex/oauthToken#copied_to").await));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_fails_is_said() {
    if no_bao() {
        return;
    }
    for (claude, problem) in [("echo OAuth error: it took too long\necho Press Enter to retry.", "OAuth error: it took too long"), ("echo hello", "ended without a token")] {
        let store = store_with(claude, FAIL).await;
        let host = store.start().await;
        let door = Door::new(&store.data).unwrap();
        yes(&store, "claude/x", "");
        let Err(Error::State(text)) = door.new_token(&order(), &wanted(TokenKind::Claude, None)).await else { panic!() };
        assert!(text.contains(problem), "{text}");
        assert!(matches!(&*store.owner.tokens.lock().unwrap().remove(0).stage.borrow(), Stage::Failed(t) if t.contains(problem)));
        // not logged in on GitHub: said before the owner is asked
        let Err(Error::State(text)) = door.new_token(&order(), &wanted(TokenKind::Claude, Some("X"))).await else { panic!() };
        assert!(text.contains("no rights") && store.owner.tokens.lock().unwrap().is_empty(), "{text}");
        host.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pasted_token_is_not_lost() {
    if no_bao() {
        return;
    }
    let store = store_with(HANG, FAIL).await;
    let host = store.start().await;
    let door = Door::new(&store.data).unwrap();
    *store.owner.keep_tokens.lock().unwrap() = true;
    let ask = || {
        let asker = Door::new(&store.data).unwrap();
        tokio::spawn(async move { asker.new_token(&order(), &wanted(TokenKind::Codex, None)).await })
    };
    let question = async || {
        loop {
            if let Some(question) = store.owner.open_tokens.lock().unwrap().pop() {
                return question;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    // a question that nobody waits for and that the owner has not touched gives way
    let first = ask();
    let (untouched, _) = question().await;
    first.abort();
    let second = ask();
    let (reply, is_begun) = question().await;
    assert!(untouched.is_closed());
    // now the owner is on the page where the token is made; the program loses its patience and asks again
    is_begun.store(true, Ordering::Relaxed);
    second.abort();
    let third = ask();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!reply.is_closed() && store.owner.open_tokens.lock().unwrap().is_empty());
    // another one wants a change
    store.owner.change.lock().unwrap().replace(true);
    tokio::time::timeout(Duration::from_secs(20), door.change(&order(), &[Change::AskAdd("*/prod-*".into())])).await.expect("not held up").unwrap();

    // OpenBao ends just when the owner answers
    let before = host.bao_pid();
    let pid = before.to_string();
    let (program, args) = if cfg!(windows) { ("taskkill", ["/F", "/PID", &pid]) } else { ("kill", ["-s", "KILL", &pid]) };
    assert!(std::process::Command::new(program).args(args).output().unwrap().status.success());
    reply.send(Some(TokenAnswer { record: "codex/oauthToken".into(), value: Zeroizing::new("fake-codex".into()) }));
    let mut stage = store.owner.tokens.lock().unwrap().remove(1).stage;
    tokio::time::timeout(Duration::from_secs(60), stage.wait_for(|stage| matches!(stage, Stage::Made { .. } | Stage::Failed(_)))).await.unwrap().unwrap();
    assert_eq!(Stage::Made { record: "codex/oauthToken".into(), not_copied: None, not_described: None }, *stage.borrow());
    assert_eq!(made("codex/oauthToken"), third.await.unwrap().unwrap()); // without one more question
    assert!(store.owner.open_tokens.lock().unwrap().is_empty());
    assert_ne!(before, host.bao_pid());
    assert_eq!("fake-codex", read(&store.page(&host).await, "codex/oauthToken").await);
    host.stop().await;
}

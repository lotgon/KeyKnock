//! What KeyKnock makes of an audit record, who asks, and the history, on made-up data.

use chrono::{Duration, Local};
use keyknock_core::*;
use serde_json::{Value, json};

fn audit(kind: &str, path: &str, operation: &str, user: &str, error: &str, response: Value) -> Value {
    json!({ "type": kind, "error": error, "auth": { "display_name": user }, "response": response,
        "request": { "id": "id-1", "path": path, "operation": operation, "remote_address": "127.0.0.1", "remote_port": 50123, "headers": {
            "x-keyknock-why": ["check%20the%20list"], "x-keyknock-program": ["tool.exe"], "x-keyknock-folder": ["C%3A%5Cwork%5Cproject-a"] } } })
}

fn shown(path: &str, operation: &str, user: &str, error: &str, response: Value) -> Option<AccessEvent> {
    Reported::done(&audit("response", path, operation, user, error, response)).map(|r| r.event)
}

#[test]
fn a_read_names_the_account_the_record_the_program_the_folder_and_the_reason() {
    let e = shown("secrets/data/acme/jira-viewer", "read", "userpass-proj", "", json!({ "data": { "data": { "value": "hmac-sha256:aa" } } })).unwrap();
    assert_eq!((AccessKind::Read, "proj", "acme/jira-viewer"), (e.kind, &*e.who, &*e.secret));
    assert_eq!(("tool.exe", r"C:\work\project-a", "check the list", Some("id-1")), (&*e.program, &*e.folder, &*e.why, e.request_id.as_deref()));
}

#[test]
fn kinds() {
    use AccessKind::*;
    for (path, operation, response, error, kind) in [
        ("secrets/data/a/b", "read", json!({ "wrap_info": { "accessor": "abc" } }), "", Read),
        ("secrets/data/a/b", "read", json!({}), "1 error occurred: permission denied", Refused),
        ("secrets/data/a/b", "read", json!({}), "invalid token", Refused),
        ("secrets/data/a/b", "read", json!({}), "1 error occurred: database not open", Failed),
        ("sys/policies/acl/x", "update", json!({}), "invalid policy", Failed),
        ("secrets/data/a/b", "read", json!({}), "", NotFound),
        ("secrets/data/a/b", "create", json!({}), "", Write),
        ("secrets/metadata/a/b", "delete", json!({}), "", Delete),
        ("secrets/destroy/a/b", "update", json!({}), "", Delete),
        ("secrets/metadata/", "list", json!({}), "permission denied", Refused),
        ("sys/policies/acl/x", "update", json!({}), "", Admin),
        ("sys/storage/raft/snapshot", "read", json!({}), "", Admin),
        ("keyknock/data/ask", "create", json!({}), "", Write),
        ("keyknock/data/ask", "read", json!({}), "permission denied", Refused),
        ("auth/userpass/login/owner", "update", json!({}), "invalid username or password", LoginFailed),
        ("auth/userpass/login/owner", "update", json!({ "data": { "error": "hmac-sha256:made-up" } }), "", LoginFailed),
        ("sys/policies/acl/x", "update", json!({ "data": { "error": "hmac-sha256:made-up" } }), "", Failed),
        ("secrets/data/a/b", "read", json!({ "data": { "data": { "error": "hmac-sha256:a field of this name" } } }), "", Read),
    ] {
        assert_eq!(Some(kind), shown(path, operation, "userpass-proj", error, response).map(|e| e.kind), "{operation} {path}");
    }
    assert_eq!("owner", shown("auth/userpass/login/owner", "update", "", "wrong", json!({})).unwrap().who);
    assert_eq!("?", shown("secrets/data/a/b", "read", "", "bad token", json!({})).unwrap().who);
}

#[test]
fn nothing_to_show() {
    for (path, operation, user, error) in [
        ("secrets/subkeys/acme/jira-viewer", "read", "userpass-proj", ""),
        ("secrets/metadata/", "list", "userpass-proj", ""),
        ("auth/userpass/login/proj", "update", "userpass-proj", ""),
        ("sys/wrapping/unwrap", "update", "userpass-proj", ""),
        ("sys/health", "read", "userpass-proj", ""),
        ("keyknock/data/ask", "read", "userpass-proj", ""),
        // KeyKnock's own requests; its failures go to the log, not into the history at every retry
        ("sys/storage/raft/snapshot", "read", "userpass-keyknock", ""),
        ("keyknock/data/ask", "read", "userpass-keyknock", "permission denied"),
    ] {
        assert_eq!(None, shown(path, operation, user, error, json!({})), "{operation} {path}");
    }
    for odd in [json!(null), json!([]), json!({}), json!({ "type": "response" }), json!({ "type": "response", "request": 1 })] {
        assert_eq!((None, None), (Reported::done(&odd), Reported::upcoming(&odd)));
    }
}

#[test]
fn the_gate_knows_what_it_lets_through() {
    use Verdict::*;
    for (account, operation, path, verdict) in [
        ("userpass-default", "read", "secrets/data/acme/x", Read),
        ("userpass-keyknock", "read", "secrets/data/acme/x", Read),
        ("userpass-owner", "update", "sys/mounts/x", Pass),
        ("userpass-root", "update", "sys/mounts/x", OwnerOnly),
        ("root", "update", "sys/mounts/x", Root),
        ("root", "read", "secrets/data/acme/x", Root),
        ("", "update", "sys/generate-root/update", OwnerOnly),
        ("token-owner", "update", "sys/mounts/x", OwnerOnly),
        ("owner", "update", "sys/mounts/x", OwnerOnly),
        ("", "update", "auth/userpass/login/owner", Pass),
        ("", "read", "sys/audit/test", Pass),
        ("userpass-default", "update", "sys/audit/test", OwnerOnly),
        ("userpass-default", "create", "secrets/data/acme/x", OwnerOnly),
        ("userpass-default", "read", "secrets/data/", OwnerOnly),
        ("userpass-default", "list", "secrets/metadata/", Pass),
        ("userpass-default", "read", "keyknock/data/ask\n", OwnerOnly),
        ("userpass-default", "read", "sys/storage/raft/snapshot", OwnerOnly),
        ("userpass-keyknock", "read", "sys/storage/raft/snapshot", Pass),
        ("userpass-keyknock", "read", "keyknock/data/permissions", Pass),
        ("userpass-default", "read", "keyknock/data/permissions", OwnerOnly),
        ("userpass-keyknock", "update", "keyknock/data/permissions", OwnerOnly),
        ("userpass-keyknock", "read", "keyknock/data/servers/acme", OwnerOnly),
        ("userpass-keyknock", "list", "keyknock/metadata/servers/", OwnerOnly),
        ("userpass-default", "read", "something/new", OwnerOnly),
        ("userpass-phrase", "update", "auth/userpass/users/owner", OwnerOnly),
    ] {
        assert_eq!(verdict, judge(account, operation, path), "{account} {operation} {path}");
    }
}

#[test]
fn a_request_that_is_about_to_run() {
    let request = |path, user, error| Reported::upcoming(&audit("request", path, "read", user, error, json!(null)));
    let (r, verdict) = request("secrets/data/acme/jira", "userpass-default", "").unwrap();
    assert_eq!((Verdict::Read, "acme/jira", "default", "127.0.0.1:50123".parse().ok()), (verdict, &*r.event.secret, &*r.event.who, r.client));
    let (r, verdict) = request("keyknock/data/permissions", "userpass-default", "").unwrap();
    assert_eq!((Verdict::OwnerOnly, "keyknock/data/permissions"), (verdict, &*r.event.secret));
    assert_eq!(None, request("secrets/data/acme/jira", "userpass-default", "permission denied"), "OpenBao refuses it by itself");
}

#[test]
fn a_text_of_a_program_stays_on_one_line() {
    assert_eq!("a b c", one_line("  a\r\n\tb\u{202e}\u{0}c "));
    assert_eq!(300, one_line(&"ä".repeat(1000)).chars().count());
}

#[test]
fn a_permission_holds_for_one_program_one_account_and_one_record() {
    let now = Local::now().fixed_offset();
    let p = Permission { who: "default".into(), app: r"C:\x\one.exe".into(), server: String::new(), record: "acme/jira".into(), signs: None, since: now, until: None };
    let e = AccessEvent { app: r"C:\x\one.exe".into(), ..AccessEvent::new(AccessKind::Ask, "default", "acme/jira") };
    assert!(p.covers(&e));
    assert_eq!(cfg!(windows), p.covers(&AccessEvent { app: r"c:\X\One.exe".into(), ..e.clone() }));
    assert!(!p.covers(&AccessEvent { app: r"C:\y\one.exe".into(), ..e.clone() }));
    assert!(!Permission { app: String::new(), ..p.clone() }.covers(&AccessEvent { app: String::new(), ..e.clone() }), "an unknown program");
    assert!(!p.covers(&AccessEvent { who: "agent".into(), ..e.clone() }));
    assert!(!p.covers(&AccessEvent { secret: "acme/jira-admin".into(), ..e.clone() }));
    assert!(!Permission { until: Some(now - Duration::seconds(1)), ..p.clone() }.covers(&e));
    // the same name on a server, and on another server, is another secret
    let on = |server: &str| AccessEvent { server: server.into(), ..e.clone() };
    let there = Permission { server: "id-1".into(), ..p.clone() };
    assert_eq!((false, true, false, false), (p.covers(&on("id-1")), there.covers(&on("id-1")), there.covers(&on("id-2")), there.covers(&e)));
    assert!(!there.is_same(&p));
    // a pattern works for an hour, never for always
    let company_of = |until| Permission { record: "acme/*".into(), until, ..p.clone() };
    assert!(company_of(Some(now + Duration::minutes(1))).covers(&e));
    assert!(!company_of(None).covers(&e));
    assert!(p.is_same(&Permission { since: now - Duration::days(1), ..p.clone() }) && !p.is_same(&company_of(None)));
    assert_eq!(("acme/*", "alone", "/x"), (&*company("acme/jira"), &*company("alone"), &*company("/x")));
}

#[test]
fn the_history_reads_what_older_versions_wrote_and_skips_what_is_broken() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("history.jsonl");
    let history = History::new(&file);
    assert!(history.last(5).unwrap().is_empty(), "no file yet");
    // the first line as the version before 2026-12-23 wrote it, the second as that of this day did
    std::fs::write(&file, concat!(
        r#"{"Time":"2026-12-21T12:16:12.9532483+01:00","Kind":"Read","Who":"default","Secret":"acme/jira","Program":"node","Why":"a test","Folder":"C:\\work"}"#, "\n",
        r#"{"Time":"2026-12-23T13:56:14.4879714+01:00","Kind":"Allowed","Who":"default","Secret":"acme/jira","Program":"node","Why":"","Folder":"","App":"claude.exe (signed by Example)","Chain":"kk < bash < claude","RequestId":"id-1","Until":"2026-12-23T14:56:14.4879714+01:00"}"#, "\n",
        "{\"Time\":\n")).unwrap();
    let mine = AccessEvent { always: true, ..AccessEvent::new(AccessKind::Allowed, "default", "acme/müller") };
    history.add(&mine).unwrap();
    let last = history.last(10).unwrap();
    assert_eq!((3, &mine), (last.len(), &last[0]));
    assert_eq!(("kk < bash < claude", Some("id-1"), true), (&*last[1].chain, last[1].request_id.as_deref(), last[1].until.is_some()));
    assert_eq!((AccessKind::Read, "", r"C:\work"), (last[2].kind, &*last[2].app, &*last[2].folder));
    assert_eq!(1, history.last(1).unwrap().len());
    assert!(!std::fs::read_to_string(&file).unwrap().contains("GoBetween"));
}

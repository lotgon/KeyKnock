//! The same checks as in tests/KeyKnock.Tests/Tests.cs, on made-up data.

use keyknock_core::*;
use std::collections::BTreeMap;

fn masked(secrets: &[&str], chunks: &[&str]) -> String {
    let mut mask = OutputMask::new(secrets.iter().copied());
    let mut output: Vec<u8> = chunks.iter().flat_map(|c| mask.process(c.as_bytes())).collect();
    output.extend(mask.flush());
    String::from_utf8(output).unwrap()
}

#[test]
fn output_mask() {
    let secret = &["s3cret-value"][..];
    assert_eq!("login with *** ok", masked(secret, &["login with s3cret-value ok"]));
    assert_eq!("a *** b", masked(secret, &["a s3cr", "et-va", "lue b"]));
    assert_eq!("a s3cr b", masked(secret, &["a s3cr", " b"]));
    assert_eq!("***!", masked(&["abcd", "abcdefgh"], &["abcdefgh!"]));
    assert_eq!("***!", masked(&["abcd", "abcdefgh"], &["abcd", "efgh!"]), "waits for the longer one");
    assert_eq!("***", masked(&["abcd", "abcdefgh"], &["abcd"]), "the longer one never came");
    assert_eq!("***e", masked(&["abcd", "abcdefgh"], &["abc", "de"]));
    assert_eq!("abc", masked(&["abc"], &["abc"]), "too short to hide");
}

fn line(key: &str, value: &str, comment: &str) -> EnvLine {
    EnvLine { key: key.into(), value: value.into(), comment: comment.into() }
}

#[test]
fn parses_what_env_files_usually_hold() {
    let text = "# comment\nexport A=1\nB=\"two words\"\nC='x#y'\nD=plain # note\n\nbad line\nE=\n\"=x\nÄ=y\nF='open\nG=\"a\" # b\n\u{feff}";
    let expected = [
        line("A", "1", "comment"),
        line("B", "two words", ""),
        line("C", "x#y", ""),
        line("D", "plain", "note"),
        line("E", "", ""),
        line("F", "'open", ""),
        line("G", "a", "b"),
    ];
    assert_eq!(&expected[..], parse_env(text));
}

#[test]
fn keeps_the_comment_right_above_a_variable() {
    let text = "\u{feff}# file header\n\n# Jira of Acme,\r\n# read-only account\nJIRA_TOKEN=kk:acme/jira-viewer#password  # for reports\nPLAIN=7\nBAD=kk:Acme\n";
    let lines = parse_env(text);
    assert_eq!("Jira of Acme, read-only account for reports", lines[0].comment);
    assert_eq!(Some("acme/jira-viewer#password".parse()), lines[0].secret());
    assert_eq!(("", None), (&*lines[1].comment, lines[1].secret()));
    assert!(lines[2].secret().unwrap().is_err());
}

#[test]
fn rewrite_changes_only_the_values_it_is_asked_to() {
    let text = "# Jira\r\nJIRA_URL=https://jira.example.com\r\nJIRA_PASSWORD=fake-pass # old one\r\n\r\n# end\r\n";
    let result = rewrite_env(text, |e| (e.key == "JIRA_PASSWORD").then(|| "kk:acme/jira-viewer#password".into()));
    assert_eq!("# Jira\nJIRA_URL=https://jira.example.com\nJIRA_PASSWORD=kk:acme/jira-viewer#password  # old one\n\n# end\n", result);
}

#[test]
fn guesses_secrets_by_name() {
    for key in ["JIRA_PASSWORD", "GITLAB_TOKEN", "HSM_API_TOKEN_WRITE", "AWS_SECRET_ACCESS_KEY", "db_pass"] {
        assert!(looks_secret(key), "{key}");
    }
    for key in ["JIRA_URL", "KEYBOARD_LAYOUT", "DB_USER"] {
        assert!(!looks_secret(key), "{key}");
    }
}

#[test]
fn a_record_name_round_trips() {
    for text in ["kk:acme/gitlab", "kk:acme/jira-viewer#password", "kk:a/b/c.d_e"] {
        assert_eq!(text, text.parse::<SecretRef>().unwrap().to_string());
    }
    let r: SecretRef = "acme/jira-viewer#password".parse().unwrap();
    assert_eq!(("acme/jira-viewer", "password", "acme"), (&*r.name, &*r.field, r.first()));
    assert_eq!("secrets/data/acme/jira-viewer", r.data_path());
    for bad in ["kk:nocompany", "kk:Acme/Jira", "acme/", "/jira", "acme//jira", "acme/*", "acme/jira#", "acme/jira#a#b", "acme/jira\n", "acme/-x", "acme/../x", ""] {
        assert_eq!(Err(Error::BadRecordName(bad.into())), bad.parse::<SecretRef>(), "{bad}");
    }
}

#[test]
fn ask_patterns() {
    for (pattern, record, expected) in [
        ("acme/jira-admin", "acme/jira-admin", true),
        ("acme/jira-admin", "acme/jira-viewer", false),
        ("acme/prod-*", "acme/prod-db", true),
        ("acme/prod-*", "acme/test-db", false),
        ("*/prod-*", "other/prod-db", true),
        ("acme/*", "acme/a.b", true),
        ("acme/a.b", "acme/axb", false),
        ("*", "anything", true),
        ("a*a", "a", false),
        ("*ab", "abab", true),
        ("a*b*c", "a-b-b-c", true),
        ("a*b*c", "a-c-b", false),
        ("", "a", false),
    ] {
        assert_eq!(expected, matches(pattern, record), "{pattern} {record}");
    }
}

#[test]
fn the_words_are_clear() {
    let words = phrase::words();
    assert!(words.len() > 900);
    assert_eq!(words.len(), words.iter().collect::<std::collections::HashSet<_>>().len());
    assert!(words.iter().all(|w| (3..=10).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase())));
    assert_eq!(phrase::LENGTH, phrase::generate().split(' ').count());
    assert_ne!(phrase::generate(), phrase::generate());
    assert_eq!("one two three", *phrase::normalize(" One,two\r\n  THREE "));
}

const KEY: [u8; 32] = {
    let mut key = [0; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = i as u8;
        i += 1;
    }
    key
};

fn content() -> BackupContent {
    BackupContent {
        time: "2026-05-11T03:00:00+02:00".into(),
        snapshot: vec![1, 2, 3, 250, 251, 252],
        keys: BTreeMap::from([("seal".into(), "fake-seal ü+/".into())]),
        settings: serde_json::json!({ "Port": 8200, "HookPort": 8202, "BaoPath": "C:\\x\\bao.exe", "AnswerSeconds": 60 }),
        clients: "{}".into(),
    }
}

#[test]
fn only_the_phrase_opens_a_backup_and_a_changed_file_is_noticed() {
    let (lock, account) = phrase::lock("one two three", &KEY).unwrap();
    let file = BackupFile::write(&lock, &KEY, &content());
    let (key, account2) = phrase::open(&BackupFile::read_lock(&file).unwrap(), "ONE two  three").unwrap();
    assert_eq!((KEY, account), (*key, account2));
    assert_eq!("fake-seal ü+/", BackupFile::read(&file, &KEY).unwrap().keys["seal"]);
    assert_eq!(Some(Error::WrongPhrase), phrase::open(&lock, "one two four").err());
    for at in [0, 30, file.len() / 2, file.len() - 1] {
        let mut broken = file.clone();
        broken[at] ^= 1;
        assert!(BackupFile::read(&broken, &KEY).is_err(), "byte {at}");
    }
    for part in [0, 5, 18, 40, file.len() - 10] {
        assert!(BackupFile::read(&file[..part], &KEY).is_err(), "only {part} bytes");
    }
    assert!(BackupFile::read(&file, &[7; 32]).is_err());
    let greedy = KeyLock { memory_kb: i32::MAX as u32, ..lock };
    assert_eq!(Some(Error::Damaged("The file is damaged.")), phrase::open(&greedy, "one two three").err());
}

#[test]
fn the_locks_open_with_the_phrase_or_the_password() {
    let locks = StoreLocks::new(phrase::lock("one two three", &KEY).unwrap().0, "Pass w0rd", &KEY, "fake-seal").unwrap();
    for opened in [locks.open_with_password("Pass w0rd"), locks.open_with_phrase("One, two, three")] {
        let opened = opened.unwrap();
        assert_eq!((KEY, "fake-seal"), (*opened.key, opened.seal.as_str()));
        assert_eq!("StoreKey", format!("{opened:?}"));
    }
    // a password is taken as it is
    for wrong in ["pass w0rd", "Pass w0rd ", "one two three"] {
        assert_eq!(Some(Error::WrongPassword), locks.open_with_password(wrong).err());
    }
    assert_eq!(Some(Error::WrongPhrase), locks.open_with_phrase("Pass w0rd").err());
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/exchange").join(name)
}

/// Tests.cs has the other half: it reads what `writes_files_for_the_csharp_version` wrote.
#[test]
fn reads_a_backup_and_locks_written_by_the_csharp_version() {
    let file = std::fs::read(fixture("csharp.kkbackup")).unwrap();
    let (key, account) = phrase::open(&BackupFile::read_lock(&file).unwrap(), "one two three").unwrap();
    let read = BackupFile::read(&file, &key).unwrap();
    assert_eq!((content().snapshot, content().keys, content().time), (read.snapshot, read.keys, read.time));
    assert_eq!((Some(8200), "{}"), (read.settings["Port"].as_i64(), &*read.clients));
    let locks: StoreLocks = serde_json::from_slice(&std::fs::read(fixture("csharp-locks.json")).unwrap()).unwrap();
    assert_eq!("fake-seal ü+/", *locks.open_with_password("Pass wörd").unwrap().seal);
    assert_eq!(std::fs::read_to_string(fixture("csharp-account.txt")).unwrap(), *account);
}

#[test]
#[ignore = "only by hand: makes the files the C# tests read"]
fn writes_files_for_the_csharp_version() {
    let (lock, account) = phrase::lock("one two three", &KEY).unwrap();
    std::fs::write(fixture("rust.kkbackup"), BackupFile::write(&lock, &KEY, &content())).unwrap();
    std::fs::write(fixture("rust-account.txt"), &*account).unwrap();
    let locks = StoreLocks::new(lock, "Pass wörd", &KEY, "fake-seal ü+/").unwrap();
    std::fs::write(fixture("rust-locks.json"), serde_json::to_vec(&locks).unwrap()).unwrap();
}

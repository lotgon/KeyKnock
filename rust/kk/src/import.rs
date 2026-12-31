//! Moves the secrets of a project's .env file into records.

use crate::{PROJECT_FILE, Result, Variable, change, descriptions, door, here, noted, options::Options, order, say, shared_notes, usage, waiting};
use keyknock_core::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use zeroize::Zeroizing;

const HEADER: &str = "# keyknock.env: the variables this project may use. No secret values: each person's KeyKnock gives their own.
# Run programs with: kk run -- <program>. See every variable and whether it is set up here: kk vars

";

pub async fn command(o: Options) -> Result<i32> {
    const USAGE: &str = "usage: kk import <.env file> --to <company> [--out keyknock.env]";
    o.only(1, USAGE)?;
    let to = o.get("--to").map(|to| to.trim_matches('/')).filter(|to| !to.is_empty()).ok_or(usage(USAGE))?;
    let given = format!("{to}/x").parse::<SecretRef>()?;
    // the new file must mean this computer, where the values go
    let to = &if given.place.is_some() { to.to_owned() } else { here()? + to };
    let source = std::path::absolute(&o.positional[0])?;
    let target = std::path::absolute(o.get("--out").map_or_else(|| source.with_file_name(PROJECT_FILE), Into::into))?;
    if target.exists() {
        return Err(usage(format!("{} already exists", target.display())));
    }
    let text = Zeroizing::new(fs_err::read_to_string(&source)?);

    let unclear = unclear_env_lines(&text);
    if !unclear.is_empty() {
        return Err(usage(format!(
            "nothing was changed, {} has values that can not be moved safely:\n  {}\n\
             Store such a value yourself through a pipe into 'kk set <company/service>', take it out of the file, and import the rest.",
            source.display(),
            unclear.join("\n  ")
        )));
    }

    let stored = Stored::read(&o).await?;
    let plan = Plan::new(&text, to, &stored);
    if !plan.problems.is_empty() {
        return Err(usage(format!("nothing was changed:\n{}\nTry it with --to {to}/<project or account>, or rename the variables.", plan.problems.join("\n"))));
    }
    // written before the owner is asked: afterwards only the name can go wrong
    let mut new = target.clone().into_os_string();
    new.push(".new");
    let new = Path::new(&new);
    fs_err::write(new, &plan.text)?;
    if !plan.changes.is_empty()
        && let Err(stop) = change(&o, "kk import", &plan.changes).await
    {
        let _ = fs_err::remove_file(new);
        return Err(stop);
    }
    let named = if target.exists() { Err(std::io::ErrorKind::AlreadyExists.into()) } else { std::fs::rename(new, &target) };
    named.map_err(|x| usage(format!("the records are stored, but the file could not get its name {}: {x}\nIt is complete, rename it: {}", target.display(), new.display())))?;

    say(plan.report.join("\n"));
    if !stored.not_compared.is_empty() {
        let names: Vec<_> = stored.not_compared.iter().map(String::as_str).collect();
        say(format!("Not compared with these records, because reading them was not allowed or asks every time: {}", names.join(", ")));
    }
    say(format!("\nWritten {}, without secret values: look through it and commit it, it is the project's list of variables.", target.display()));
    say("Rename records to company/service#field where you like (kk set, then edit the file).");
    say(format!("Check the project with 'kk vars' and 'kk run -- <program>', then the owner deletes {}.", source.display()));
    Ok(0)
}

/// What the store has already.
#[derive(Default)]
struct Stored {
    names: HashSet<String>,
    /// Value → where it lives, so that one password is kept once however many projects use it.
    values: HashMap<String, SecretRef>,
    not_compared: BTreeSet<String>,
}

impl Stored {
    async fn read(o: &Options) -> Result<Stored> {
        let door = door()?;
        let order = Order { why: "looking for values that are already stored".into(), ..order(o, "kk import") };
        let mut stored = Stored::default();
        let mut compare = vec![];
        let here = here()?;
        for record in door.list(&order).await? {
            // no question at every read only for a comparison
            if record.asks || record.fields.is_empty() {
                stored.not_compared.insert(record.name.clone());
            } else {
                compare.push(record.clone());
            }
            stored.names.insert(record.name);
        }
        // a field with an odd name can not be asked for, and an SSH key is for nobody
        let fields = compare.iter().flat_map(|r| r.fields.iter().filter(|f| *f != ssh::SSH_FIELD).map({
            let here = &here;
            move |f| format!("{here}{}#{f}", r.name)
        }));
        let fields: Vec<_> = fields.filter(|f| f.parse::<SecretRef>().is_ok()).collect();
        if fields.is_empty() {
            return Ok(stored);
        }
        match waiting(door.read(&order, &fields)).await? {
            ReadOutcome::Values(values) => {
                for (name, value) in values {
                    stored.values.entry(value.to_string()).or_insert(name.parse()?);
                }
            }
            // without the owner's yes the import goes on, only without sharing
            _ => stored.not_compared.extend(compare.into_iter().map(|r| r.name)),
        }
        Ok(stored)
    }
}

struct Plan {
    /// The new keyknock.env.
    text: String,
    changes: Vec<Change>,
    /// What happens to every variable.
    report: Vec<String>,
    problems: Vec<String>,
}

impl Plan {
    fn new(source: &str, to: &str, stored: &Stored) -> Plan {
        let (mut names, mut values) = (stored.names.clone(), stored.values.clone());
        let (mut changes, mut report, mut problems) = (vec![], vec![], vec![]);
        let mut records: HashMap<String, SecretRef> = HashMap::new();
        let text = rewrite_env(source, |e| {
            let key = &e.key;
            if e.value.starts_with("encrypted:") {
                report.push(format!("  {key}: skipped, the value is encrypted by another tool"));
                return None;
            }
            if e.value.is_empty() || !looks_secret(key) {
                report.push(format!("  {key}: not a secret, kept as it is"));
                return None;
            }
            if let Some(same) = values.get(&e.value) {
                report.push(format!("  {key}: already stored as {}, shared", same.full()));
                records.insert(key.clone(), same.clone());
                return Some(same.to_string());
            }
            let secret: SecretRef = match format!("{to}/{}", key.to_ascii_lowercase().replace('_', "-")).parse() {
                Ok(secret) => secret,
                Err(x) => {
                    problems.push(format!("  {key}: {x}"));
                    return None;
                }
            };
            if !names.insert(secret.name.clone()) {
                problems.push(format!("  {key}: {} already holds another value", secret.written()));
                return None;
            }
            report.push(format!("  {key}: stored as {}", secret.written()));
            changes.push(Change::Set { secret: secret.to_string(), value: Zeroizing::new(e.value.clone()) });
            let line = secret.to_string();
            records.insert(key.clone(), secret.clone());
            values.insert(e.value.clone(), secret);
            Some(line)
        });
        let lines = parse_env(source);
        // a comment may repeat a secret, or be a line with one that somebody has switched off
        let off = source.lines().filter_map(|line| parse_env_line(line.trim().strip_prefix('#')?.trim_start_matches('#')));
        let mut secrets: Vec<_> = lines.iter().cloned().chain(off).filter(|e| looks_secret(&e.key) && e.value.len() > 3).map(|e| e.value).collect();
        secrets.retain(|value| !value.starts_with(SecretRef::SCHEME));
        secrets.sort_by_key(|value| std::cmp::Reverse(value.len()));
        let (text, count) = without_secrets(&text, &secrets);
        if count > 0 {
            report.push(format!("  comments: {count} with a secret in them, which is {TAKEN_OUT} in the new file"));
        }
        let described = lines.into_iter().filter(|e| !secrets.iter().any(|value| e.comment.contains(value.as_str()) || e.notes.each().iter().any(|(_, note)| note.contains(value.as_str()))));
        let described: Vec<Variable> = described.map(|e| (e.clone(), records.get(&e.key).cloned())).collect();
        if !changes.is_empty() {
            changes.extend(descriptions(&described));
            let is_new: HashSet<_> = changes.iter().filter_map(|c| if let Change::Set { secret, .. } = c { Some(secret.parse::<SecretRef>().ok()?.written()) } else { None }).collect();
            match shared_notes(Path::new("the file"), &described) {
                Ok(notes) => changes.extend(notes.iter().filter(|(record, _)| is_new.contains(record)).flat_map(|(record, notes)| noted(record, notes))),
                Err(x) => report.push(format!("  comments: not taken over, because in {}", x.text)),
            }
        }
        Plan { text: format!("{HEADER}{text}"), changes, report, problems }
    }
}

const TAKEN_OUT: &str = "<secret>";

/// The new file gets committed, so its comments may not repeat a secret. Gives back how many did.
fn without_secrets(text: &str, secrets: &[String]) -> (String, usize) {
    let mut count = 0;
    let lines = text.lines().map(|line| {
        let comment = if line.trim_start().starts_with('#') { line.len() } else { parse_env_line(line).map_or(0, |e| e.comment.len()) };
        let (kept, comment) = line.trim_end().split_at(line.trim_end().len().saturating_sub(comment));
        let clean = secrets.iter().fold(comment.to_owned(), |text, secret| text.replace(secret.as_str(), TAKEN_OUT));
        count += usize::from(clean != comment);
        if clean == comment { line.to_owned() } else { format!("{kept}{clean}") }
    });
    let text = lines.collect::<Vec<_>>().join("\n") + "\n";
    (text, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(records: &[(&str, &str)]) -> Stored {
        let mut stored = Stored::default();
        for (name, value) in records {
            let secret: SecretRef = name.parse().unwrap();
            stored.names.insert(secret.name.clone());
            stored.values.insert(value.to_string(), secret);
        }
        stored
    }

    #[test]
    fn new_records_get_what_the_comments_say_for_everybody() {
        let source = "# access: Read all\nONE_TOKEN=fake-1\n# access: of an old one\nOLD_TOKEN=fake-old\n# about: like fake-3\nTHREE_TOKEN=fake-3\n";
        let plan = Plan::new(source, "acme", &stored(&[("acme/old", "fake-old")]));
        let notes: Vec<_> = plan.changes.iter().filter(|c| !matches!(c, Change::Set { .. })).collect();
        assert_eq!(vec![&Change::Access { record: "acme/one-token".into(), access: "Read all".into() }], notes);
        // a wrong one does not stop the import
        let plan = Plan::new("# site: main office\nONE_TOKEN=fake-1\n", "acme", &stored(&[]));
        assert!(plan.problems.is_empty() && plan.changes.len() == 1);
        assert!(plan.report.iter().any(|line| line.contains("above ONE_TOKEN: a site is an address")), "{:?}", plan.report);
    }

    #[test]
    fn secrets_become_names_and_everything_else_stays() {
        let source = "# the server\nURL=https://x.example.com\n\nONE_TOKEN=fake-1  # first\nTWO_TOKEN=fake-2\nAGAIN_TOKEN=fake-1\nSAME_KEY=fake-old\nOTHER_KEY=encrypted:abc\nEMPTY_KEY=\n";
        let plan = Plan::new(source, "acme/web", &stored(&[("acme/old#password", "fake-old")]));
        assert_eq!(
            format!("{HEADER}# the server\nURL=https://x.example.com\n\nONE_TOKEN=kk:acme/web/one-token  # first\nTWO_TOKEN=kk:acme/web/two-token\nAGAIN_TOKEN=kk:acme/web/one-token\nSAME_KEY=kk:acme/old#password\nOTHER_KEY=encrypted:abc\nEMPTY_KEY=\n"),
            plan.text
        );
        let set = |secret: &str, value: &str| Change::Set { secret: secret.into(), value: Zeroizing::new(value.into()) };
        let first = Change::Describe { record: "acme/web/one-token".into(), text: "first".into(), only_new: true };
        assert_eq!(vec![set("kk:acme/web/one-token", "fake-1"), set("kk:acme/web/two-token", "fake-2"), first], plan.changes);
        assert!(plan.problems.is_empty() && !plan.report.join("").contains("fake-"));
    }

    #[test]
    fn no_comment_takes_a_secret_along() {
        let source = "# was fake-one before\nA_TOKEN=fake-one-longer  # not fake-one-longer, é\n#B_TOKEN=fake-off\n## export C_KEY=\"fake off\" # old\nURL=https://x.example.com # with fake-two\nD_KEY='fake-two'\n# PLAIN=5432\n# see kk:acme/x\nE_KEY=fake-one\n";
        let plan = Plan::new(source, "acme/web", &stored(&[]));
        assert_eq!(
            format!("{HEADER}# was <secret> before\nA_TOKEN=kk:acme/web/a-token  # not <secret>, é\n#B_TOKEN=<secret>\n## export C_KEY=\"<secret>\" # old\nURL=https://x.example.com # with <secret>\nD_KEY=kk:acme/web/d-key\n# PLAIN=5432\n# see kk:acme/x\nE_KEY=kk:acme/web/e-key\n"),
            plan.text
        );
        assert!(plan.report.iter().any(|line| line.contains("comments: 5 with a secret")), "{:?}", plan.report);
        let described: Vec<_> = plan.changes.iter().filter(|c| matches!(c, Change::Describe { .. })).collect();
        assert!(!format!("{described:?}").contains("fake"), "{described:?}");
    }

    #[test]
    fn a_taken_or_impossible_name_is_a_problem() {
        let plan = Plan::new("ONE_TOKEN=fake-1\n_KEY=fake-2\nA_KEY=fake-3\na_key=fake-4\n", "acme", &stored(&[("acme/one-token", "fake-other")]));
        assert_eq!(3, plan.problems.len(), "{:?}", plan.problems);
        assert!(!plan.problems.join("").contains("fake-"));
    }
}

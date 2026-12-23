//! Moves the secrets of a project's .env file into records.

use crate::{PROJECT_FILE, Result, change, door, options::Options, order, say, usage, waiting};
use keyknock_core::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

const HEADER: &str = "# keyknock.env: the variables this project may use. No values: each person's KeyKnock gives their own.
# Run programs with: kk run -- <program>. See every variable and whether it is set up here: kk vars

";

pub async fn command(o: Options) -> Result<i32> {
    const USAGE: &str = "usage: kk import <.env file> --to <company> [--out keyknock.env]";
    o.only(1, USAGE)?;
    let to = o.get("--to").map(|to| to.trim_matches('/')).filter(|to| !to.is_empty()).ok_or(usage(USAGE))?;
    format!("{to}/x").parse::<SecretRef>()?;
    let source = std::path::absolute(&o.positional[0])?;
    let target = std::path::absolute(o.get("--out").map_or_else(|| source.with_file_name(PROJECT_FILE), Into::into))?;
    if target.exists() {
        return Err(usage(format!("{} already exists", target.display())));
    }
    let text = Zeroizing::new(fs_err::read_to_string(&source)?);

    let stored = Stored::read(&o).await?;
    let plan = Plan::new(&text, to, &stored);
    if !plan.problems.is_empty() {
        return Err(usage(format!("nothing was changed:\n{}\nTry it with --to {to}/<project or account>, or rename the variables.", plan.problems.join("\n"))));
    }
    if !plan.changes.is_empty() {
        change(&o, "kk import", &plan.changes).await?;
    }
    write_new(&target, &plan.text).map_err(|x| usage(format!("the records are stored, but {x}\nRun the same command again: it finds the values and writes the file.")))?;

    say(plan.report.join("\n"));
    if !stored.not_compared.is_empty() {
        let names: Vec<_> = stored.not_compared.iter().map(String::as_str).collect();
        say(format!("Not compared with these records, because reading them was not allowed or asks every time: {}", names.join(", ")));
    }
    say(format!("\nWritten {} (no values inside: commit it, it is the project's list of variables).", target.display()));
    say("Rename records to company/service#field where you like (kk set, then edit the file).");
    say(format!("Check the project with 'kk vars' and 'kk run -- <program>', then delete {} yourself.", source.display()));
    Ok(0)
}

fn write_new(file: &Path, text: &str) -> std::io::Result<()> {
    fs_err::File::create_new(file)?.write_all(text.as_bytes())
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
        for record in door.list(&order).await? {
            // no question at every read only for a comparison
            if record.asks || record.fields.is_empty() {
                stored.not_compared.insert(record.name.clone());
            } else {
                compare.push(record.clone());
            }
            stored.names.insert(record.name);
        }
        // one question for as many as KeyKnock takes. Without the owner's yes the import goes on, only without sharing.
        let mut allowed = true;
        for some in compare.chunks(MOST_RECORDS) {
            let fields: Vec<_> = some.iter().flat_map(|r| r.fields.iter().map(move |f| format!("{}#{f}", r.name))).collect();
            // a field with an odd name can not be asked for
            let fields: Vec<_> = fields.into_iter().filter(|f| f.parse::<SecretRef>().is_ok()).collect();
            let outcome = if allowed && !fields.is_empty() { Some(waiting(door.read(&order, &fields)).await?) } else { None };
            if let Some(ReadOutcome::Values(values)) = outcome {
                for (name, value) in values {
                    stored.values.entry(value.to_string()).or_insert(name.parse()?);
                }
            } else {
                allowed = false;
                stored.not_compared.extend(some.iter().map(|r| r.name.clone()));
            }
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
                report.push(format!("  {key}: already stored as {}#{}, shared", same.name, same.field));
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
                problems.push(format!("  {key}: {} already holds another value", secret.name));
                return None;
            }
            report.push(format!("  {key}: stored as {}", secret.name));
            changes.push(Change::Set { secret: secret.to_string(), value: Zeroizing::new(e.value.clone()) });
            let line = secret.to_string();
            values.insert(e.value.clone(), secret);
            Some(line)
        });
        Plan { text: format!("{HEADER}{text}"), changes, report, problems }
    }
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
    fn secrets_become_names_and_everything_else_stays() {
        let source = "# the server\nURL=https://x.example.com\n\nONE_TOKEN=fake-1  # first\nTWO_TOKEN=fake-2\nAGAIN_TOKEN=fake-1\nSAME_KEY=fake-old\nOTHER_KEY=encrypted:abc\nEMPTY_KEY=\n";
        let plan = Plan::new(source, "acme/web", &stored(&[("acme/old#password", "fake-old")]));
        assert_eq!(
            format!("{HEADER}# the server\nURL=https://x.example.com\n\nONE_TOKEN=kk:acme/web/one-token  # first\nTWO_TOKEN=kk:acme/web/two-token\nAGAIN_TOKEN=kk:acme/web/one-token\nSAME_KEY=kk:acme/old#password\nOTHER_KEY=encrypted:abc\nEMPTY_KEY=\n"),
            plan.text
        );
        let set = |secret: &str, value: &str| Change::Set { secret: secret.into(), value: Zeroizing::new(value.into()) };
        assert_eq!(vec![set("kk:acme/web/one-token", "fake-1"), set("kk:acme/web/two-token", "fake-2")], plan.changes);
        assert!(plan.problems.is_empty() && !plan.report.join("").contains("fake-"));
    }

    #[test]
    fn a_taken_or_impossible_name_is_a_problem() {
        let plan = Plan::new("ONE_TOKEN=fake-1\n_KEY=fake-2\nA_KEY=fake-3\na_key=fake-4\n", "acme", &stored(&[("acme/one-token", "fake-other")]));
        assert_eq!(3, plan.problems.len(), "{:?}", plan.problems);
        assert!(!plan.problems.join("").contains("fake-"));
    }
}

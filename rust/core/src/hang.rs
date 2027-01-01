//! OpenBao can hang (see aidoc/openbao-notes.md), and then nobody gets a secret until it is started again. In some hangs it still
//! answers what it has in memory, so it also has to look into its database now and then.

use crate::{BaoClient, log};
use std::time::Duration;
use tokio::time::sleep;

pub(crate) struct Pace {
    pub pause: Duration,
    /// For one answer.
    pub limit: Duration,
    /// A login costs OpenBao some 50 ms of work, so it is tried only every so many times.
    pub login_every: u32,
}

pub(crate) const USUAL: Pace = Pace { pause: Duration::from_secs(5), limit: Duration::from_secs(10), login_every: 12 };
/// One late answer is normal, for example after the computer slept.
const LIMIT: u32 = 3;

/// Comes back when OpenBao hangs. `nobody`: the beginning of account names that do not exist. `is_blocked`: it may be silent just now.
pub(crate) async fn wait_for_hang(bao: &BaoClient, nobody: &str, pace: &Pace, is_blocked: impl Fn() -> bool) {
    let (mut round, mut missed) = (0u32, 0);
    loop {
        if missed == 0 {
            sleep(pace.pause).await;
            round = round.wrapping_add(1);
        }
        let silent = if is_blocked() {
            None
        } else if !bao.answers(pace.limit).await {
            Some("")
        // a new name every time: OpenBao remembers also that there is none
        } else if round % pace.login_every == 1 % pace.login_every && !bao.answers_login(&format!("{nobody}{round}-{missed}"), pace.limit).await {
            Some(" to a login")
        } else {
            None
        };
        let Some(what) = silent else {
            missed = 0;
            continue;
        };
        missed += 1;
        log::info(&format!("OpenBao did not answer{what} for {} seconds ({missed} of {LIMIT})", pace.limit.as_secs()));
        if missed == LIMIT {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::Path, routing::{get, post}};
    use std::{future::pending, sync::{Arc, Mutex}};

    /// Something that answers like OpenBao, but the first `silent` logins never.
    async fn stand_in(silent: usize) -> (BaoClient, Arc<Mutex<Vec<String>>>) {
        let users = Arc::new(Mutex::new(vec![]));
        let seen = users.clone();
        let login = move |Path(user): Path<String>| async move {
            let count = { let mut seen = seen.lock().unwrap(); seen.push(user); seen.len() };
            if count <= silent { pending().await } else { "{}" }
        };
        let routes = Router::new().route("/v1/sys/seal-status", get(|| async { "{}" })).route("/v1/auth/userpass/login/{user}", post(login));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bao = BaoClient::new(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, routes).await });
        (bao, users)
    }

    const FAST: Pace = Pace { pause: Duration::from_millis(5), limit: Duration::from_millis(300), login_every: 3 };

    async fn hangs(bao: &BaoClient, is_blocked: bool) -> bool {
        tokio::time::timeout(Duration::from_secs(3), wait_for_hang(bao, "nobody-", &FAST, || is_blocked)).await.is_ok()
    }

    #[tokio::test]
    async fn a_hang_in_which_the_status_still_answers_is_noticed() {
        let (bao, users) = stand_in(usize::MAX).await;
        assert!(bao.answers(FAST.limit).await);
        assert!(hangs(&bao, false).await);
        assert_eq!(["nobody-1-0", "nobody-1-1", "nobody-1-2"], *users.lock().unwrap().as_slice());
    }

    #[tokio::test]
    async fn late_answers_are_no_hang() {
        let (bao, users) = stand_in(2).await;
        let ((blocked, blocked_users), (quick, _)) = (stand_in(usize::MAX).await, stand_in(0).await);
        assert_eq!((false, false, false), tokio::join!(hangs(&bao, false), hangs(&blocked, true), hangs(&quick, false)));
        assert!(users.lock().unwrap().len() > 3 && blocked_users.lock().unwrap().is_empty());
    }
}

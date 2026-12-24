//! A program in a terminal that nobody sees. Some programs show what they make only on a screen.

use crate::{Error, Result};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use std::io::{Read, Write};
use std::num::NonZeroU16;
use std::path::Path;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const ROWS: NonZeroU16 = NonZeroU16::new(60).unwrap();
/// So many that no line of the program is broken in two.
const COLUMNS: NonZeroU16 = NonZeroU16::new(1000).unwrap();
/// Nothing new for so long: the screen is not in the middle of a change.
const CALM: Duration = Duration::from_millis(300);
/// The last output may come a little after the end of the program.
const REST: Duration = Duration::from_secs(1);
/// Nothing new for so long: the program waits for somebody.
const STILL: Duration = Duration::from_secs(5);

/// Runs the program until `look` finds something on its screen, and then ends it. `look` hears too whether nothing
/// more is to come on this screen. `None`: the program ended without that, or `stop` came first. It blocks the thread.
pub(crate) fn watch<T>(program: &Path, args: &[&str], without: &[&str], stop: &CancellationToken, look: impl Fn(&str, bool) -> Option<T>) -> Result<Option<T>> {
    let failed = |x: &dyn std::fmt::Display| Error::State(format!("{} does not start: {x}", program.display()));
    let pair = native_pty_system().openpty(PtySize { rows: ROWS.get(), cols: COLUMNS.get(), pixel_width: 0, pixel_height: 0 }).map_err(|x| failed(&x))?;
    let mut command = CommandBuilder::new(program);
    command.args(args);
    without.iter().for_each(|name| command.env_remove(name));
    let mut reader = pair.master.try_clone_reader().map_err(|x| failed(&x))?;
    let mut writer = pair.master.take_writer().map_err(|x| failed(&x))?;
    let mut child = pair.slave.spawn_command(command).map_err(|x| failed(&x))?;
    drop(pair.slave);

    let (sender, output) = channel();
    // on Windows it ends when the terminal is closed, and not with the program
    std::thread::spawn(move || {
        let mut buffer = Zeroizing::new([0; 8192]);
        while let Ok(count @ 1..) = reader.read(&mut *buffer) {
            // on to the end, also when nobody wants it any more: an older Windows closes a terminal only after all of it is read
            let _ = sender.send(Zeroizing::new(buffer[..count].to_vec()));
        }
    });

    let mut screen = vt100::Parser::new(ROWS, COLUMNS, 0);
    let mut last = Instant::now();
    let mut ended: Option<Instant> = None;
    let found = loop {
        if stop.is_cancelled() {
            break None;
        }
        if ended.is_none() && child.try_wait().is_ok_and(|status| status.is_some()) {
            ended = Some(Instant::now());
        }
        let is_closed = match output.recv_timeout(Duration::from_millis(100)) {
            Ok(bytes) => {
                // Windows asks where the cursor is, and shows nothing before it has an answer
                if bytes.windows(4).any(|w| w == b"\x1b[6n") {
                    let _ = writer.write_all(b"\x1b[1;1R").and_then(|()| writer.flush());
                }
                screen.process(&bytes);
                last = Instant::now();
                continue;
            }
            Err(x) => x == RecvTimeoutError::Disconnected,
        };
        if last.elapsed() < CALM && !is_closed {
            continue;
        }
        let has_ended = ended.is_some_and(|at| is_closed || at.elapsed() > REST);
        let found = look(&Zeroizing::new(screen.screen().contents()), has_ended || last.elapsed() > STILL);
        if found.is_some() || has_ended {
            break found;
        }
        if is_closed {
            std::thread::sleep(CALM); // the program has closed its screen, but still runs
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Ok(found)
}

//! Process signals that must end the UI with the terminal restored.

use std::io;

/// Which termination request arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// SIGINT (or console Ctrl+C on Windows).
    Interrupt,
    /// SIGTERM (or console Ctrl+Break on Windows).
    Terminate,
    /// SIGHUP: the controlling terminal went away (console close on Windows).
    Hangup,
}

#[cfg(unix)]
mod platform {
    use super::Signal;
    use std::io;
    use tokio::signal::unix::{signal, Signal as Stream, SignalKind};

    pub struct Listener {
        interrupt: Stream,
        terminate: Stream,
        hangup: Stream,
    }

    impl Listener {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
                hangup: signal(SignalKind::hangup())?,
            })
        }

        pub async fn recv(&mut self) -> Signal {
            tokio::select! {
                _ = self.interrupt.recv() => Signal::Interrupt,
                _ = self.terminate.recv() => Signal::Terminate,
                _ = self.hangup.recv() => Signal::Hangup,
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::Signal;
    use std::io;
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, CtrlBreak, CtrlC, CtrlClose};

    pub struct Listener {
        interrupt: CtrlC,
        terminate: CtrlBreak,
        hangup: CtrlClose,
    }

    impl Listener {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                interrupt: ctrl_c()?,
                terminate: ctrl_break()?,
                hangup: ctrl_close()?,
            })
        }

        pub async fn recv(&mut self) -> Signal {
            tokio::select! {
                _ = self.interrupt.recv() => Signal::Interrupt,
                _ = self.terminate.recv() => Signal::Terminate,
                _ = self.hangup.recv() => Signal::Hangup,
            }
        }
    }
}

/// Listener for [`Signal`]s; install before entering raw mode.
pub struct Signals(platform::Listener);

impl Signals {
    /// Install the handlers.
    ///
    /// # Errors
    ///
    /// Returns the OS error when a handler cannot be registered.
    pub fn new() -> io::Result<Self> {
        platform::Listener::new().map(Self)
    }

    /// Wait for the next signal.
    pub async fn recv(&mut self) -> Signal {
        self.0.recv().await
    }
}

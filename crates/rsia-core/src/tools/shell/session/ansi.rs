//! Bounded ANSI convergence and terminal mode tracking for PTY session
//! output (spec 52.1 §3 rule 12, spec 52.5 §3 rule 5).
//!
//! The state machine runs on every PTY output block before the bytes enter the
//! session buffer. It removes CSI, OSC, and two-byte escapes, and it records
//! the two modes named keys depend on: DECCKM (`?1h`/`?1l`) and bracketed
//! paste (`?2004h`/`?2004l`), both reset by `ESC c`. A sequence never exceeds
//! its byte budget and never swallows the text that follows it.

/// The DECCKM and bracketed paste modes of one PTY session (spec 52.5 §3
/// rule 5). Both start `false` and `ESC c` resets both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionModes {
    /// DECCKM: arrow keys and Home/End send SS3 instead of CSI.
    pub app_cursor: bool,
    /// Bracketed paste was enabled by the program (`?2004h`).
    pub bracketed_paste: bool,
}

/// Longest CSI sequence kept before the rest is discarded to its final byte.
const MAX_CSI_BYTES: u16 = 256;
/// Longest OSC sequence kept before the rest is discarded to its terminator.
const MAX_OSC_BYTES: u16 = 4096;
/// Most numeric parameters recorded from one CSI sequence.
const MAX_PARAMS: usize = 8;

/// Where the state machine currently is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Normal output.
    Ground,
    /// After an ESC byte.
    Esc,
    /// Inside a CSI sequence (`ESC [`).
    Csi,
    /// Inside an OSC sequence (`ESC ]`).
    Osc,
}

/// The bounded stripping and mode-tracking state of one PTY session.
#[derive(Debug)]
pub struct AnsiState {
    kind: Kind,
    /// Bytes consumed by the current CSI sequence, including `ESC [` and any
    /// private prefix.
    csi_len: u16,
    /// The sequence exceeded the CSI budget; discard until its final byte.
    csi_overflow: bool,
    /// The CSI sequence opened with `?`.
    csi_private: bool,
    /// Numeric parameters seen so far.
    params: [u32; MAX_PARAMS],
    /// How many entries of `params` are filled.
    param_count: usize,
    /// The parameter being read.
    current: u32,
    /// Whether `current` holds at least one digit.
    has_current: bool,
    /// Bytes consumed by the current OSC sequence.
    osc_len: u16,
    /// The previous OSC byte was ESC (potential `ESC \` terminator).
    osc_esc: bool,
    modes: SessionModes,
}

impl Default for AnsiState {
    fn default() -> Self {
        Self {
            kind: Kind::Ground,
            csi_len: 0,
            csi_overflow: false,
            csi_private: false,
            params: [0; MAX_PARAMS],
            param_count: 0,
            current: 0,
            has_current: false,
            osc_len: 0,
            osc_esc: false,
            modes: SessionModes::default(),
        }
    }
}

impl AnsiState {
    /// The current DECCKM and bracketed paste snapshot (spec 52.1 §3 rule 12).
    #[must_use]
    pub const fn modes(&self) -> SessionModes {
        self.modes
    }

    /// Starts a fresh CSI sequence.
    fn begin_csi(&mut self) {
        self.kind = Kind::Csi;
        self.csi_len = 2;
        self.csi_overflow = false;
        self.csi_private = false;
        self.param_count = 0;
        self.current = 0;
        self.has_current = false;
    }

    /// Records the byte count of a CSI sequence and reports overflow.
    fn csi_advance(&mut self) -> bool {
        self.csi_len = self.csi_len.saturating_add(1);
        if self.csi_len > MAX_CSI_BYTES {
            self.csi_overflow = true;
        }
        self.csi_overflow
    }

    /// Pushes the in-progress numeric parameter.
    fn push_param(&mut self) {
        if self.has_current {
            if self.param_count < MAX_PARAMS {
                self.params[self.param_count] = self.current;
                self.param_count += 1;
            }
            self.current = 0;
            self.has_current = false;
        }
    }

    /// Applies a finished `h` or `l` sequence to the tracked modes.
    fn apply_modes(&mut self, enable: bool) {
        if !self.csi_private {
            return;
        }
        for index in 0..self.param_count {
            match self.params[index] {
                1 => self.modes.app_cursor = enable,
                2004 => self.modes.bracketed_paste = enable,
                _ => {}
            }
        }
    }

    /// Feeds one byte; appends plain bytes to `out`.
    fn step(&mut self, byte: u8, out: &mut Vec<u8>) {
        match self.kind {
            Kind::Ground => {
                if byte == 0x1b {
                    self.kind = Kind::Esc;
                } else {
                    out.push(byte);
                }
            }
            Kind::Esc => match byte {
                b'[' => self.begin_csi(),
                b']' => {
                    self.kind = Kind::Osc;
                    self.osc_len = 2;
                    self.osc_esc = false;
                }
                b'c' => {
                    // RIS: reset both tracked modes.
                    self.modes = SessionModes::default();
                    self.kind = Kind::Ground;
                }
                0x1b => {}
                _ => {
                    // A two-byte escape (including unsupported final bytes) is
                    // dropped with its ESC.
                    self.kind = Kind::Ground;
                }
            },
            Kind::Csi => self.step_csi(byte),
            Kind::Osc => {
                self.osc_len = self.osc_len.saturating_add(1);
                if self.osc_esc {
                    self.osc_esc = false;
                    if byte == b'\\' {
                        self.kind = Kind::Ground;
                    }
                    return;
                }
                if byte == 0x07 {
                    self.kind = Kind::Ground;
                } else if byte == 0x1b {
                    self.osc_esc = true;
                } else if self.osc_len > MAX_OSC_BYTES {
                    // Bounded: keep discarding until the terminator resets us.
                    self.osc_len = 0;
                }
            }
        }
    }

    /// One byte of a CSI sequence.
    fn step_csi(&mut self, byte: u8) {
        if self.csi_overflow {
            if (0x40..=0x7e).contains(&byte) {
                self.kind = Kind::Ground;
                self.csi_overflow = false;
            }
            return;
        }
        if self.csi_advance() {
            if (0x40..=0x7e).contains(&byte) {
                self.kind = Kind::Ground;
                self.csi_overflow = false;
            }
            return;
        }
        match byte {
            0x30..=0x3f => {
                if byte == b'?' && self.csi_len == 3 {
                    self.csi_private = true;
                } else if byte.is_ascii_digit() {
                    self.current = self
                        .current
                        .saturating_mul(10)
                        .saturating_add(u32::from(byte - b'0'));
                    self.has_current = true;
                } else if byte == b';' {
                    self.push_param();
                }
            }
            0x20..=0x2f => {}
            0x40..=0x7e => {
                self.push_param();
                match byte {
                    b'h' => self.apply_modes(true),
                    b'l' => self.apply_modes(false),
                    _ => {}
                }
                self.kind = Kind::Ground;
            }
            _ => {
                // An unexpected control byte aborts the sequence.
                self.kind = Kind::Ground;
            }
        }
    }
}

/// Strips ANSI sequences from `input` and updates `state`, returning the plain
/// bytes (spec 52.1 §3 rule 12).
/// The state update is the point of the call, so dropping the returned bytes
/// is a legitimate way to feed the tracker.
pub fn strip_ansi_bytes(input: &[u8], state: &mut AnsiState) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &byte in input {
        state.step(byte, &mut out);
    }
    out
}

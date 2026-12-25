//! Receive volume of a radio on a sound input.
//!
//! A radio behind a sound interface (a handheld on a USB sound card, decoded by
//! Direwolf) needs its volume set by hand every time it is turned on. The modem hears the
//! sound, not this node, so the operator names the sound input the radio is on, and the
//! node listens to it alongside the modem and reports how loud it is. Nothing here holds
//! back a transmission: the level informs the operator.
//!
//! Only the level is kept. The sound itself is measured and dropped, never stored, sent
//! or decoded.
//!
//! The platform side ([`SoundInputs`]) is registered by the binary (`am-audio`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

/// Readings below this are quiet: nothing is coming from the radio (off, squelched, or
/// its volume at zero).
pub const QUIET: f32 = 5.0;
/// Lowest level that modems decode comfortably.
pub const LOW: f32 = 30.0;
/// What to aim for.
pub const AIM: f32 = 50.0;
/// Highest level that leaves headroom for louder stations.
pub const HIGH: f32 = 70.0;
/// The level of a full-scale signal, the top of the scale.
pub const FULL: f32 = 200.0;

/// Readings per second.
const PER_SECOND: u32 = 10;
/// How many readings the recent peak and the verdict look back over (3 s).
const RECENT: usize = 30;
/// How often the gain is read back, in readings, in case it was changed elsewhere.
const GAIN_EVERY: u32 = 20;
/// Pause before listening again after a failure.
const RETRY: Duration = Duration::from_secs(5);

/// A radio's sound input (`[audio.<driver name>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudioConfig {
    /// The sound input's id, as the Frequencies page lists it.
    pub input: String,
    /// Its name when it was chosen. If the id is gone (a USB sound card moved to another
    /// port), the only input of this name is used.
    #[serde(default)]
    pub name: String,
    /// Let the node adjust the input's gain, slowly, to keep the level in range.
    #[serde(default)]
    pub auto_gain: bool,
}

/// A sound input of this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SoundInput {
    /// Stable id.
    pub id: String,
    /// Name for people.
    pub name: String,
}

/// The computer's sound inputs. Calls block; none may change how the input runs (its
/// sample rate or format), because a modem is using it at the same time.
pub trait SoundInputs: Send + Sync {
    /// The inputs present now.
    ///
    /// # Errors
    /// Why they cannot be listed, for the operator.
    fn list(&self) -> Result<Vec<SoundInput>, String>;

    /// Listen to an input until `stop` says so, handing over its first channel's samples
    /// (full scale is 1.0) with their sample rate.
    ///
    /// # Errors
    /// Why listening failed or ended, for the operator.
    fn listen(
        &self,
        id: &str,
        stop: &dyn Fn() -> bool,
        heard: &mut dyn FnMut(&[f32], u32),
    ) -> Result<(), String>;

    /// The input's gain, 0.0 to 1.0. `None` if it has no gain that can be set.
    fn gain(&self, id: &str) -> Option<f32>;

    /// Set the input's gain, 0.0 to 1.0.
    ///
    /// # Errors
    /// Why it could not be set, for the operator.
    fn set_gain(&self, id: &str, gain: f32) -> Result<(), String>;
}

/// The loudness of a tenth of a second.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Reading {
    /// 0 to [`FULL`]. A full-scale tone reads 200 and half of it 100, which is also how
    /// Direwolf's `audio level` counts, so its advice and ours use the same numbers.
    pub level: f32,
    /// The input ran out of range: samples are cut off at full scale.
    pub clipped: bool,
}

impl Reading {
    /// Measure a block of samples, reordering it.
    ///
    /// The level is the 98th percentile of the distance from the middle. For a tone that
    /// is its amplitude; for the hiss of an open squelch it is where a modem's peak
    /// detector settles; and a click does not move it.
    #[must_use]
    pub fn of(block: &mut [f32]) -> Self {
        if block.is_empty() {
            return Self {
                level: 0.0,
                clipped: false,
            };
        }
        let clipped = block.iter().filter(|x| x.abs() >= 0.999).count() >= 3;
        // Cheap sound cards add a constant offset.
        #[allow(clippy::cast_precision_loss)]
        let middle = block.iter().sum::<f32>() / block.len() as f32;
        for x in block.iter_mut() {
            *x = (*x - middle).abs();
        }
        let at = (block.len() * 98 / 100).min(block.len() - 1);
        let (_, p98, _) = block.select_nth_unstable_by(at, f32::total_cmp);
        Self {
            level: (*p98 * FULL).clamp(0.0, FULL),
            clipped,
        }
    }
}

/// Cuts a stream of samples into tenths of a second.
#[derive(Debug, Default)]
struct Meter {
    block: Vec<f32>,
}

impl Meter {
    fn push(&mut self, samples: &[f32], rate: u32, mut each: impl FnMut(Reading)) {
        let size = (rate / PER_SECOND).max(1) as usize;
        for &s in samples {
            self.block.push(if s.is_finite() { s } else { 0.0 });
            if self.block.len() >= size {
                each(Reading::of(&mut self.block));
                self.block.clear();
            }
        }
    }
}

fn median(levels: &mut [f32]) -> Option<f32> {
    if levels.is_empty() {
        return None;
    }
    let mid = levels.len() / 2;
    Some(*levels.select_nth_unstable_by(mid, f32::total_cmp).1)
}

/// Automatic gain: small steps, seconds apart, and only while something is heard.
///
/// A modem already evens out differences between stations by itself. This only corrects a
/// volume knob that is somewhat off, so it is slow on purpose and leaves the gain alone
/// while the level is in range.
#[derive(Debug, Default)]
struct AutoGain {
    heard: Vec<f32>,
    clipped: usize,
    /// Readings to skip while a change takes effect.
    settling: u32,
}

impl AutoGain {
    /// Readings with sound between decisions (2 s).
    const WINDOW: usize = 20;

    /// The gain to change to, if it should change.
    fn step(&mut self, r: Reading, gain: f32) -> Option<f32> {
        if self.settling > 0 {
            self.settling -= 1;
            return None;
        }
        if r.level < QUIET {
            return None;
        }
        self.heard.push(r.level);
        self.clipped += usize::from(r.clipped);
        if self.heard.len() < Self::WINDOW {
            return None;
        }
        let level = median(&mut self.heard)?;
        let clipping = self.clipped > Self::WINDOW / 2;
        self.heard.clear();
        self.clipped = 0;
        let step = if clipping || level > 2.0 * HIGH || level < LOW / 2.0 {
            0.10
        } else {
            0.05
        };
        let new = if clipping || level > HIGH {
            gain - step
        } else if level < LOW {
            gain + step
        } else {
            return None;
        }
        .clamp(0.0, 1.0);
        self.settling = 3;
        ((new - gain).abs() > 0.001).then_some(new)
    }
}

/// What the level means for the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Nothing is coming from the radio.
    Quiet,
    /// Below [`LOW`].
    Low,
    /// In range.
    Good,
    /// Above [`HIGH`].
    High,
    /// The input is overloaded.
    Clipping,
}

/// A radio's sound input as the operator sees it.
#[derive(Debug, Clone, Serialize)]
pub struct AudioView {
    /// Its settings.
    #[serde(flatten)]
    pub config: AudioConfig,
    /// Sound is being measured.
    pub listening: bool,
    /// Why not, or what is going on.
    pub detail: String,
    /// The latest level, while listening.
    pub level: Option<f32>,
    /// The highest level of the last seconds.
    pub peak: Option<f32>,
    /// What the last seconds mean, once there are any.
    pub verdict: Option<Verdict>,
    /// The input's gain, if it has one that can be set.
    pub gain: Option<f32>,
}

#[derive(Debug, Default)]
struct State {
    /// The input in use: the configured one, or the one found by name.
    id: String,
    auto_gain: bool,
    listening: bool,
    detail: String,
    recent: VecDeque<Reading>,
    gain: Option<f32>,
}

impl State {
    fn verdict(&self) -> Option<Verdict> {
        if self.recent.is_empty() {
            return None;
        }
        let mut heard: Vec<f32> = self
            .recent
            .iter()
            .map(|r| r.level)
            .filter(|&l| l >= QUIET)
            .collect();
        // A click on a silent channel is not a level to judge.
        if heard.len() < 3 {
            return Some(Verdict::Quiet);
        }
        let clipped = self.recent.iter().filter(|r| r.clipped).count();
        let level = median(&mut heard)?;
        Some(if clipped * 2 > heard.len() {
            Verdict::Clipping
        } else if level > HIGH {
            Verdict::High
        } else if level < LOW {
            Verdict::Low
        } else {
            Verdict::Good
        })
    }
}

/// Listens to one radio's sound input on its own thread until dropped.
pub(crate) struct Monitor {
    config: AudioConfig,
    state: Arc<Mutex<State>>,
    inputs: Arc<dyn SoundInputs>,
    stop: CancellationToken,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Monitor {
    pub(crate) fn start(
        radio: &str,
        config: AudioConfig,
        inputs: Arc<dyn SoundInputs>,
        stop: CancellationToken,
    ) -> Self {
        let state = Arc::new(Mutex::new(State {
            id: config.input.clone(),
            auto_gain: config.auto_gain,
            detail: "starting".into(),
            ..State::default()
        }));
        let me = Self {
            config: config.clone(),
            state: state.clone(),
            inputs: inputs.clone(),
            stop: stop.clone(),
        };
        let name = radio.to_string();
        let thread = std::thread::Builder::new()
            .name(format!("audio {radio}"))
            .spawn(move || watch(&name, &config, inputs.as_ref(), &state, &stop));
        if let Err(e) = thread {
            me.state.lock().expect("lock").detail = format!("cannot start listening: {e}");
        }
        me
    }

    pub(crate) fn config(&self) -> &AudioConfig {
        &self.config
    }

    /// Switch automatic gain without interrupting the measurement.
    pub(crate) fn set_auto_gain(&mut self, on: bool) {
        self.config.auto_gain = on;
        self.state.lock().expect("lock").auto_gain = on;
    }

    /// A handle to set the gain with, which can block and so is used without locks held.
    pub(crate) fn gain_control(&self) -> GainControl {
        GainControl {
            inputs: self.inputs.clone(),
            state: self.state.clone(),
        }
    }

    pub(crate) fn view(&self) -> AudioView {
        let s = self.state.lock().expect("lock");
        AudioView {
            config: self.config.clone(),
            listening: s.listening,
            detail: s.detail.clone(),
            level: s.recent.back().map(|r| r.level),
            peak: s.recent.iter().map(|r| r.level).reduce(f32::max),
            verdict: s.verdict(),
            gain: s.gain,
        }
    }
}

/// Sets a monitored input's gain.
pub(crate) struct GainControl {
    inputs: Arc<dyn SoundInputs>,
    state: Arc<Mutex<State>>,
}

impl GainControl {
    pub(crate) fn set(&self, gain: f32) -> Result<(), String> {
        let id = self.state.lock().expect("lock").id.clone();
        self.inputs.set_gain(&id, gain.clamp(0.0, 1.0))?;
        // The input may round it to its own steps.
        let now = self.inputs.gain(&id);
        self.state.lock().expect("lock").gain = now;
        Ok(())
    }
}

/// The configured input, or the only one with its name.
fn find(config: &AudioConfig, inputs: &dyn SoundInputs) -> Result<SoundInput, String> {
    let all = inputs.list()?;
    if let Some(i) = all.iter().find(|i| i.id == config.input) {
        return Ok(i.clone());
    }
    let label = if config.name.is_empty() {
        &config.input
    } else {
        &config.name
    };
    let mut same = all.iter().filter(|i| i.name == config.name);
    match (same.next(), same.next()) {
        (Some(i), None) => Ok(i.clone()),
        (Some(_), Some(_)) => Err(format!(
            "several sound inputs are called '{label}' now: choose the radio's again"
        )),
        _ => Err(format!("the sound input '{label}' is not connected")),
    }
}

fn watch(
    radio: &str,
    config: &AudioConfig,
    inputs: &dyn SoundInputs,
    state: &Mutex<State>,
    stop: &CancellationToken,
) {
    let mut said = String::new();
    while !stop.is_cancelled() {
        let ended = find(config, inputs).and_then(|i| {
            {
                let mut s = state.lock().expect("lock");
                s.id.clone_from(&i.id);
                s.detail = format!("waiting for sound from {}", i.name);
            }
            listen(radio, &i, inputs, state, stop)
        });
        if stop.is_cancelled() {
            return;
        }
        let why = ended
            .err()
            .unwrap_or_else(|| "the sound input stopped".into());
        if why != said {
            tracing::warn!(radio, reason = %why, "receive volume not measured");
            said.clone_from(&why);
        }
        {
            let mut s = state.lock().expect("lock");
            s.listening = false;
            s.recent.clear();
            s.gain = None;
            s.detail = why;
        }
        let mut left = RETRY;
        while !left.is_zero() && !stop.is_cancelled() {
            let nap = left.min(Duration::from_millis(200));
            std::thread::sleep(nap);
            left -= nap;
        }
    }
}

fn listen(
    radio: &str,
    input: &SoundInput,
    inputs: &dyn SoundInputs,
    state: &Mutex<State>,
    stop: &CancellationToken,
) -> Result<(), String> {
    let mut meter = Meter::default();
    let mut agc = AutoGain::default();
    let mut count: u32 = 0;
    inputs.listen(&input.id, &|| stop.is_cancelled(), &mut |samples, rate| {
        meter.push(samples, rate, |r| {
            if count % GAIN_EVERY == 0 {
                let now = inputs.gain(&input.id);
                state.lock().expect("lock").gain = now;
            }
            count = count.wrapping_add(1);
            let (auto, gain) = {
                let mut s = state.lock().expect("lock");
                if !s.listening {
                    s.listening = true;
                    s.detail = format!("listening to {}", input.name);
                }
                if s.recent.len() == RECENT {
                    s.recent.pop_front();
                }
                s.recent.push_back(r);
                (s.auto_gain, s.gain)
            };
            let Some(gain) = gain.filter(|_| auto) else {
                agc = AutoGain::default();
                return;
            };
            if let Some(new) = agc.step(r, gain) {
                match inputs.set_gain(&input.id, new) {
                    Ok(()) => {
                        let now = inputs.gain(&input.id);
                        tracing::debug!(radio, from = gain, to = ?now, "automatic gain");
                        state.lock().expect("lock").gain = now;
                    }
                    Err(e) => tracing::warn!(radio, error = %e, "automatic gain"),
                }
            }
        });
    })
}

#[cfg(test)]
#[allow(clippy::cast_precision_loss)]
mod tests {
    use super::*;

    fn tone(amplitude: f32, offset: f32) -> Vec<f32> {
        (0..4800)
            .map(|i| offset + amplitude * (i as f32 * 0.157).sin())
            .collect()
    }

    /// Roughly Gaussian noise (sum of 12 uniforms) from a small generator.
    fn hiss(sigma: f32) -> Vec<f32> {
        let mut x = 0x2545_f491_u32;
        let mut uniform = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as f32 / u32::MAX as f32
        };
        (0..4800)
            .map(|_| sigma * ((0..12).map(|_| uniform()).sum::<f32>() - 6.0))
            .collect()
    }

    #[test]
    fn levels_of_tones_hiss_and_overload() {
        let level = |mut v: Vec<f32>| Reading::of(&mut v);
        // A quarter of full scale is the 50 to aim for, whatever the card's offset.
        assert!((level(tone(0.25, 0.0)).level - 50.0).abs() < 1.0);
        assert!((level(tone(0.25, 0.1)).level - 50.0).abs() < 1.0);
        // The 98th percentile of a Gaussian is 2.33 sigma.
        let h = level(hiss(0.1));
        assert!((h.level - 46.5).abs() < 3.0, "{h:?}");
        assert!(!h.clipped);
        // Clicks do not count as level.
        let mut v = tone(0.0, 0.0);
        v[100] = 1.0;
        assert!(level(v).level < 1.0);
        let over = level(tone(3.0, 0.0).iter().map(|x| x.clamp(-1.0, 1.0)).collect());
        assert!(over.clipped && over.level > 190.0);
        assert!(level(Vec::new()).level == 0.0);
    }

    #[test]
    fn readings_come_ten_a_second_across_chunks() {
        let mut m = Meter::default();
        let mut n = 0;
        for chunk in vec![0.1; 48_000].chunks(1_000) {
            m.push(chunk, 48_000, |_| n += 1);
        }
        assert_eq!(n, 10);
    }

    #[test]
    fn verdicts() {
        let v = |levels: &[f32], clipped: bool| {
            State {
                recent: levels
                    .iter()
                    .map(|&level| Reading { level, clipped })
                    .collect(),
                ..State::default()
            }
            .verdict()
        };
        assert_eq!(v(&[], false), None);
        assert_eq!(v(&[0.0, 1.0, 90.0, 1.0], false), Some(Verdict::Quiet));
        // A packet on a squelched channel is judged by the packet, not the silence.
        assert_eq!(
            v(&[0.0, 0.0, 0.0, 0.0, 50.0, 52.0, 51.0], false),
            Some(Verdict::Good)
        );
        assert_eq!(v(&[20.0; 5], false), Some(Verdict::Low));
        assert_eq!(v(&[90.0; 5], false), Some(Verdict::High));
        assert_eq!(v(&[199.0; 5], true), Some(Verdict::Clipping));
    }

    /// Runs automatic gain against an input whose level follows `level(gain)`.
    fn settle(mut gain: f32, level: impl Fn(f32) -> f32) -> (f32, usize) {
        let mut a = AutoGain::default();
        let mut changes = 0;
        for _ in 0..3_000 {
            let l = level(gain);
            let r = Reading {
                level: l.min(FULL),
                clipped: l >= FULL,
            };
            if let Some(g) = a.step(r, gain) {
                gain = g;
                changes += 1;
            }
        }
        (gain, changes)
    }

    #[test]
    fn automatic_gain_settles_in_range_and_stays() {
        // 35 dB of gain range, like common USB sound cards.
        let card = |knob: f32| move |g: f32| knob * 10f32.powf(35.0 * g / 20.0);
        for (start, knob) in [(1.0, 20.0), (0.0, 8.0), (0.5, 7.0), (1.0, 60.0)] {
            let (g, changes) = settle(start, card(knob));
            let l = card(knob)(g);
            assert!((LOW..=HIGH).contains(&l), "gain {g} level {l}");
            assert!(changes <= 20, "{changes} changes");
        }
        // Too loud even at the lowest gain: it stops there instead of cycling.
        assert!(settle(0.3, card(150.0)).0 < 0.001);
        // Silence never raises the gain.
        assert_eq!(settle(0.4, |_| 2.0), (0.4, 0));
    }

    struct Fake(Vec<SoundInput>);
    impl SoundInputs for Fake {
        fn list(&self) -> Result<Vec<SoundInput>, String> {
            Ok(self.0.clone())
        }
        fn listen(
            &self,
            _: &str,
            _: &dyn Fn() -> bool,
            _: &mut dyn FnMut(&[f32], u32),
        ) -> Result<(), String> {
            Ok(())
        }
        fn gain(&self, _: &str) -> Option<f32> {
            None
        }
        fn set_gain(&self, _: &str, _: f32) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn an_input_that_moved_is_found_by_name_only_when_that_is_certain() {
        let input = |id: &str, name: &str| SoundInput {
            id: id.into(),
            name: name.into(),
        };
        let cfg = AudioConfig {
            input: "port-1".into(),
            name: "USB".into(),
            auto_gain: false,
        };
        let f = |l: Vec<SoundInput>| find(&cfg, &Fake(l)).map(|i| i.id);
        assert_eq!(
            f(vec![input("port-1", "USB"), input("port-2", "USB")]).unwrap(),
            "port-1"
        );
        assert_eq!(f(vec![input("port-2", "USB")]).unwrap(), "port-2");
        assert!(f(vec![input("port-2", "USB"), input("port-3", "USB")]).is_err());
        assert!(f(vec![input("mic", "Webcam")]).is_err());
    }
}

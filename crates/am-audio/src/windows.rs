//! Windows: WASAPI shared mode, through `cpal`.

use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::{Duration, Instant};

use am_host::audio::{SoundInput, SoundInputs};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, SampleFormat, SizedSample};

/// How long an open input may stay silent before it is opened again.
const STALLED: Duration = Duration::from_secs(5);

/// WASAPI capture devices.
#[derive(Debug, Default)]
pub struct Wasapi(());

enum Msg {
    Samples(Vec<f32>),
    Failed(String),
}

fn open<T: SizedSample>(
    device: &cpal::Device,
    config: cpal::StreamConfig,
    tx: std::sync::mpsc::SyncSender<Msg>,
) -> Result<cpal::Stream, cpal::Error>
where
    f32: FromSample<T>,
{
    let channels = usize::from(config.channels.max(1));
    let failed = tx.clone();
    device.build_input_stream(
        config,
        move |data: &[T], _: &cpal::InputCallbackInfo| {
            let first = data.iter().step_by(channels);
            // If the reader is behind, this block is not measured.
            let _ = tx.try_send(Msg::Samples(first.map(|&s| f32::from_sample_(s)).collect()));
        },
        move |e| {
            let _ = failed.try_send(Msg::Failed(e.to_string()));
        },
        None,
    )
}

impl SoundInputs for Wasapi {
    fn list(&self) -> Result<Vec<SoundInput>, String> {
        let devices = cpal::default_host()
            .input_devices()
            .map_err(|e| e.to_string())?;
        Ok(devices
            .filter_map(|d| {
                Some(SoundInput {
                    id: d.id().ok()?.to_string(),
                    name: d.description().ok()?.name().to_string(),
                })
            })
            .collect())
    }

    fn listen(
        &self,
        id: &str,
        stop: &dyn Fn() -> bool,
        heard: &mut dyn FnMut(&[f32], u32),
    ) -> Result<(), String> {
        let wanted = id.parse().map_err(|e: cpal::Error| e.to_string())?;
        let device = cpal::default_host()
            .device_by_id(&wanted)
            .ok_or("the sound input is not connected")?;
        // The format shared by every program that uses the input.
        let format = device.default_input_config().map_err(|e| e.to_string())?;
        let config = format.config();
        let rate = config.sample_rate;
        let (tx, rx) = sync_channel(64);
        let stream = match format.sample_format() {
            SampleFormat::F32 => open::<f32>(&device, config, tx),
            SampleFormat::I16 => open::<i16>(&device, config, tx),
            SampleFormat::I32 => open::<i32>(&device, config, tx),
            other => return Err(format!("sound format {other} is not supported")),
        }
        .map_err(|e| e.to_string())?;
        stream.play().map_err(|e| e.to_string())?;
        let mut last = Instant::now();
        while !stop() {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(Msg::Samples(s)) => {
                    last = Instant::now();
                    heard(&s, rate);
                }
                Ok(Msg::Failed(why)) => return Err(why),
                Err(RecvTimeoutError::Timeout) if last.elapsed() < STALLED => {}
                Err(_) => return Err("no sound data arrives from this input".into()),
            }
        }
        Ok(())
    }

    fn gain(&self, _: &str) -> Option<f32> {
        None
    }

    fn set_gain(&self, _: &str, _: f32) -> Result<(), String> {
        Err("setting the gain is not available on Windows yet: use the sound settings".into())
    }
}

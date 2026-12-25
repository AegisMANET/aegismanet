//! macOS: Core Audio.
//!
//! The input is read with the device's own IO procedure, in the format the device is
//! already running in. Higher-level libraries set the device's format when they open it,
//! which every other program using the device would notice, the modem included.
//!
//! macOS asks for microphone access the first time. Until it is allowed, the samples are
//! all zero; Core Audio reports no error.

use std::ffi::c_void;
use std::ptr::{null, NonNull};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use am_host::audio::{SoundInput, SoundInputs};
use objc2_core_audio::{
    kAudioDevicePropertyDeviceUID, kAudioDevicePropertyStreams, kAudioDevicePropertyVolumeScalar,
    kAudioHardwarePropertyDevices, kAudioObjectPropertyElementMain, kAudioObjectPropertyName,
    kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyScopeInput, kAudioObjectSystemObject,
    kAudioStreamPropertyVirtualFormat, AudioDeviceCreateIOProcID, AudioDeviceDestroyIOProcID,
    AudioDeviceIOProcID, AudioDeviceStart, AudioDeviceStop, AudioObjectGetPropertyData,
    AudioObjectGetPropertyDataSize, AudioObjectHasProperty, AudioObjectID,
    AudioObjectIsPropertySettable, AudioObjectPropertyAddress, AudioObjectSetPropertyData,
};
use objc2_core_audio_types::{
    kAudioFormatFlagIsFloat, kAudioFormatLinearPCM, AudioBufferList, AudioStreamBasicDescription,
    AudioTimeStamp,
};
use objc2_core_foundation::{CFRetained, CFString};

/// How long a running input may deliver nothing before it is opened again.
const STALLED: Duration = Duration::from_secs(5);
/// Channels looked at for a gain when the device has no overall one.
const MAX_CHANNELS: u32 = 8;

/// Core Audio input devices.
#[derive(Debug, Default)]
pub struct CoreAudio(());

fn address(selector: u32, scope: u32, element: u32) -> AudioObjectPropertyAddress {
    AudioObjectPropertyAddress {
        mSelector: selector,
        mScope: scope,
        mElement: element,
    }
}

fn check(status: i32, what: &str) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{what}: Core Audio error {status}"))
    }
}

fn size_of_property(object: AudioObjectID, a: &AudioObjectPropertyAddress) -> Option<u32> {
    let mut size = 0u32;
    // SAFETY: both pointers are to live values for the duration of the call.
    let status = unsafe {
        AudioObjectGetPropertyDataSize(
            object,
            NonNull::from(a),
            0,
            null(),
            NonNull::from(&mut size),
        )
    };
    (status == 0).then_some(size)
}

/// Read a property whose value is a `T`.
///
/// # Safety
/// The property's value must be a plain `T`, valid for any bytes Core Audio writes.
unsafe fn get<T: Default>(object: AudioObjectID, a: &AudioObjectPropertyAddress) -> Option<T> {
    let mut value = T::default();
    let mut size = u32::try_from(size_of::<T>()).ok()?;
    // SAFETY: Core Audio writes at most `size` bytes, which is the size of `value`.
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            NonNull::from(a),
            0,
            null(),
            NonNull::from(&mut size),
            NonNull::from(&mut value).cast(),
        )
    };
    (status == 0 && size as usize == size_of::<T>()).then_some(value)
}

/// Read a property that lists objects (devices, streams).
fn objects(
    object: AudioObjectID,
    a: &AudioObjectPropertyAddress,
) -> Result<Vec<AudioObjectID>, String> {
    let mut size = size_of_property(object, a).ok_or("cannot list the sound devices")?;
    let mut ids: Vec<AudioObjectID> = vec![0; size as usize / size_of::<AudioObjectID>()];
    if ids.is_empty() {
        return Ok(ids);
    }
    // SAFETY: Core Audio writes at most `size` bytes of object ids, and `ids` holds that
    // many.
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            NonNull::from(a),
            0,
            null(),
            NonNull::from(&mut size),
            NonNull::from(ids.as_mut_slice()).cast(),
        )
    };
    check(status, "listing the sound devices")?;
    ids.truncate(size as usize / size_of::<AudioObjectID>());
    Ok(ids)
}

fn devices() -> Result<Vec<AudioObjectID>, String> {
    #[allow(clippy::cast_sign_loss)]
    let system = kAudioObjectSystemObject as AudioObjectID;
    objects(
        system,
        &address(
            kAudioHardwarePropertyDevices,
            kAudioObjectPropertyScopeGlobal,
            kAudioObjectPropertyElementMain,
        ),
    )
}

fn input_streams(device: AudioObjectID) -> Vec<AudioObjectID> {
    let a = address(
        kAudioDevicePropertyStreams,
        kAudioObjectPropertyScopeInput,
        kAudioObjectPropertyElementMain,
    );
    objects(device, &a).unwrap_or_default()
}

/// A string property of a device.
fn string(device: AudioObjectID, selector: u32) -> Option<String> {
    let a = address(
        selector,
        kAudioObjectPropertyScopeGlobal,
        kAudioObjectPropertyElementMain,
    );
    let mut value: *mut CFString = std::ptr::null_mut();
    let mut size = u32::try_from(size_of::<*mut CFString>()).ok()?;
    // SAFETY: the two string properties used here hold one CFString reference.
    let status = unsafe {
        AudioObjectGetPropertyData(
            device,
            NonNull::from(&a),
            0,
            null(),
            NonNull::from(&mut size),
            NonNull::from(&mut value).cast(),
        )
    };
    if status != 0 {
        return None;
    }
    // SAFETY: Core Audio hands over the reference, which the caller releases.
    let s = unsafe { CFRetained::from_raw(NonNull::new(value)?) };
    Some(s.to_string())
}

fn device(id: &str) -> Result<AudioObjectID, String> {
    let uid = id
        .strip_prefix("coreaudio:")
        .ok_or_else(|| format!("'{id}' is not a Core Audio sound input"))?;
    devices()?
        .into_iter()
        .find(|&d| string(d, kAudioDevicePropertyDeviceUID).as_deref() == Some(uid))
        .ok_or_else(|| "the sound input is not connected".into())
}

/// The elements that hold the input gain: the overall one, or else one for each channel.
fn gain_elements(device: AudioObjectID) -> Vec<AudioObjectPropertyAddress> {
    let settable = |element: u32| {
        let a = address(
            kAudioDevicePropertyVolumeScalar,
            kAudioObjectPropertyScopeInput,
            element,
        );
        let mut yes = 0;
        // SAFETY: both pointers are to live values for the duration of the calls.
        let ok = unsafe {
            AudioObjectHasProperty(device, NonNull::from(&a))
                && AudioObjectIsPropertySettable(device, NonNull::from(&a), NonNull::from(&mut yes))
                    == 0
        };
        (ok && yes != 0).then_some(a)
    };
    settable(kAudioObjectPropertyElementMain).map_or_else(
        || (1..=MAX_CHANNELS).filter_map(settable).collect(),
        |a| vec![a],
    )
}

/// What the IO procedure needs.
struct Feed {
    tx: SyncSender<Vec<f32>>,
}

/// Copies the first channel out. Runs on Core Audio's thread.
unsafe extern "C-unwind" fn io(
    _device: AudioObjectID,
    _now: NonNull<AudioTimeStamp>,
    input: NonNull<AudioBufferList>,
    _input_time: NonNull<AudioTimeStamp>,
    _output: NonNull<AudioBufferList>,
    _output_time: NonNull<AudioTimeStamp>,
    client: *mut c_void,
) -> i32 {
    // SAFETY: `client` is the `Feed` given to `AudioDeviceCreateIOProcID`, which is never
    // freed.
    let feed = unsafe { &*client.cast::<Feed>() };
    // SAFETY: Core Audio passes a valid buffer list for the duration of the call, and
    // `mBuffers` holds `mNumberBuffers` entries, of which the first is read.
    let list = unsafe { input.as_ref() };
    if list.mNumberBuffers == 0 {
        return 0;
    }
    let b = &list.mBuffers[0];
    if b.mData.is_null() {
        return 0;
    }
    // SAFETY: `listen` has checked that the format is packed 32-bit float, and the buffer
    // holds `mDataByteSize` bytes of it.
    let data = unsafe {
        std::slice::from_raw_parts(
            b.mData.cast::<f32>().cast_const(),
            b.mDataByteSize as usize / size_of::<f32>(),
        )
    };
    let first = data.iter().step_by(b.mNumberChannels.max(1) as usize);
    // If the reader is behind, this block is not measured.
    let _ = feed.tx.try_send(first.copied().collect());
    0
}

/// A running IO procedure, stopped and removed when dropped.
struct Running {
    device: AudioObjectID,
    proc_id: AudioDeviceIOProcID,
}

impl Drop for Running {
    fn drop(&mut self) {
        // SAFETY: `proc_id` was created for `device` and is removed only here.
        unsafe {
            AudioDeviceStop(self.device, self.proc_id);
            AudioDeviceDestroyIOProcID(self.device, self.proc_id);
        }
    }
}

impl SoundInputs for CoreAudio {
    fn list(&self) -> Result<Vec<SoundInput>, String> {
        Ok(devices()?
            .into_iter()
            .filter(|&d| !input_streams(d).is_empty())
            .filter_map(|d| {
                Some(SoundInput {
                    id: format!("coreaudio:{}", string(d, kAudioDevicePropertyDeviceUID)?),
                    name: string(d, kAudioObjectPropertyName)?,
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
        let device = device(id)?;
        // The IO procedure reads the first stream.
        let stream = *input_streams(device)
            .first()
            .ok_or("this sound device has no input")?;
        let a = address(
            kAudioStreamPropertyVirtualFormat,
            kAudioObjectPropertyScopeGlobal,
            kAudioObjectPropertyElementMain,
        );
        // SAFETY: this property is an `AudioStreamBasicDescription`, plain numbers.
        let format = unsafe { get::<Format>(stream, &a) }
            .ok_or("the sound input does not say what format it runs in")?
            .0;
        if format.mFormatID != kAudioFormatLinearPCM
            || format.mFormatFlags & kAudioFormatFlagIsFloat == 0
            || format.mBitsPerChannel != 32
        {
            return Err("the sound input runs in a format that is not supported".into());
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let rate = format.mSampleRate as u32;
        let (tx, rx) = sync_channel(64);
        // Core Audio does not say when its thread has left the IO procedure for the last
        // time, so this small allocation is never freed. One is made each time an input
        // is opened.
        let feed: &'static Feed = Box::leak(Box::new(Feed { tx }));
        let mut proc_id: AudioDeviceIOProcID = None;
        // SAFETY: `io` matches the callback type and `feed` lives forever.
        let status = unsafe {
            AudioDeviceCreateIOProcID(
                device,
                Some(io),
                std::ptr::from_ref(feed).cast_mut().cast(),
                NonNull::from(&mut proc_id),
            )
        };
        check(status, "opening the sound input")?;
        let running = Running { device, proc_id };
        // SAFETY: `proc_id` was just created for `device`.
        check(
            unsafe { AudioDeviceStart(device, running.proc_id) },
            "starting the sound input",
        )?;
        let mut last = Instant::now();
        while !stop() {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(s) => {
                    last = Instant::now();
                    heard(&s, rate);
                }
                Err(RecvTimeoutError::Timeout) if last.elapsed() < STALLED => {}
                Err(_) => return Err("no sound data arrives from this input".into()),
            }
        }
        Ok(())
    }

    fn gain(&self, id: &str) -> Option<f32> {
        let device = device(id).ok()?;
        let a = *gain_elements(device).first()?;
        // SAFETY: a volume scalar is one 32-bit float.
        unsafe { get::<f32>(device, &a) }.map(|g| g.clamp(0.0, 1.0))
    }

    fn set_gain(&self, id: &str, gain: f32) -> Result<(), String> {
        let device = device(id)?;
        let elements = gain_elements(device);
        if elements.is_empty() {
            return Err("this sound input has no gain that can be set".into());
        }
        let mut value = gain.clamp(0.0, 1.0);
        for a in elements {
            // SAFETY: a volume scalar is one 32-bit float, which `value` is.
            let status = unsafe {
                AudioObjectSetPropertyData(
                    device,
                    NonNull::from(&a),
                    0,
                    null(),
                    4,
                    NonNull::from(&mut value).cast(),
                )
            };
            check(status, "setting the gain")?;
        }
        Ok(())
    }
}

/// [`AudioStreamBasicDescription`] with a default, for [`get`].
#[repr(transparent)]
struct Format(AudioStreamBasicDescription);

impl Default for Format {
    fn default() -> Self {
        Self(AudioStreamBasicDescription {
            mSampleRate: 0.0,
            mFormatID: 0,
            mFormatFlags: 0,
            mBytesPerPacket: 0,
            mFramesPerPacket: 0,
            mBytesPerFrame: 0,
            mChannelsPerFrame: 0,
            mBitsPerChannel: 0,
            mReserved: 0,
        })
    }
}

//! Lists the sound inputs, or prints the receive level of one for ten seconds:
//! `cargo run -p am-audio --example levels -- "USB Audio Device"`. It only listens.

use std::time::{Duration, Instant};

use am_host::audio::{Reading, SoundInputs};

fn main() -> Result<(), String> {
    let sound = am_audio::System::default();
    let wanted = std::env::args().nth(1);
    let inputs = sound.list()?;
    let Some(input) = inputs.iter().find(|i| Some(&i.name) == wanted.as_ref()) else {
        for i in inputs {
            println!("{}  [{}]  gain {:?}", i.name, i.id, sound.gain(&i.id));
        }
        return Ok(());
    };
    println!("{}: gain {:?}", input.name, sound.gain(&input.id));
    let end = Instant::now() + Duration::from_secs(10);
    let mut block = Vec::new();
    sound.listen(&input.id, &|| Instant::now() > end, &mut |s, rate| {
        block.extend_from_slice(s);
        if block.len() >= rate as usize / 2 {
            println!("{} Hz  {:?}", rate, Reading::of(&mut block));
            block.clear();
        }
    })
}

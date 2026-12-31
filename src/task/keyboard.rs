use core::pin::Pin;
use core::task::{Context, Poll};
use crossbeam_queue::ArrayQueue;
use futures_util::stream::{Stream, StreamExt};
use futures_util::task::AtomicWaker;
use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};
use spin::Once;

static SCANCODE_QUEUE: Once<ArrayQueue<u8>> = Once::new();
static WAKER: AtomicWaker = AtomicWaker::new();

/// Called by the keyboard interrupt handler. It must stay tiny: no
/// allocation, no decoding, no blocking. It only queues the raw byte.
pub(crate) fn add_scancode(scancode: u8) {
    if let Some(queue) = SCANCODE_QUEUE.get() {
        if queue.push(scancode).is_err() {
            // Bounded queue: under a flood we drop input rather than grow.
            crate::put_str(23, 2, b"WARNING: keyboard queue full, input dropped", crate::RED);
        } else {
            WAKER.wake();
        }
    }
}

pub struct ScancodeStream {
    _private: (),
}

impl ScancodeStream {
    pub fn new() -> Self {
        SCANCODE_QUEUE.call_once(|| ArrayQueue::new(100));
        ScancodeStream { _private: () }
    }
}

impl Stream for ScancodeStream {
    type Item = u8;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<u8>> {
        let queue = SCANCODE_QUEUE.get().expect("scancode queue not initialized");

        if let Some(scancode) = queue.pop() {
            return Poll::Ready(Some(scancode));
        }

        WAKER.register(cx.waker());
        match queue.pop() {
            Some(scancode) => {
                WAKER.take();
                Poll::Ready(Some(scancode))
            }
            None => Poll::Pending,
        }
    }
}

/// The keyboard task: decode scancodes and hand characters to the screen.
pub async fn print_keypresses() {
    let mut scancodes = ScancodeStream::new();
    let mut keyboard = Keyboard::new(
        ScancodeSet1::new(),
        layouts::Us104Key,
        HandleControl::Ignore,
    );

    let (mut alt,mut ctrl)=(false,false);
    while let Some(scancode) = scancodes.next().await {
        if let Ok(Some(mut key_event)) = keyboard.add_byte(scancode) {
            use pc_keyboard::KeyCode;
            // pc-keyboard 0.7 Set 1 calls scan code 0x2b Oem7. The US
            // layout expects Oem5 for the same ANSI backslash/pipe key.
            if key_event.code == KeyCode::Oem7 { key_event.code = KeyCode::Oem5; }
            let decoded=keyboard.process_keyevent(key_event);
            match scancode {
                0x38=>alt=true,0xb8=>alt=false,0x1d=>ctrl=true,0x9d=>ctrl=false,
                15|75|77 if alt && crate::video::active()=>{crate::gui::shortcut(scancode);continue;}
                46|47 if ctrl && crate::video::active()=>{crate::gui::shortcut(scancode);continue;}
                _=>{}
            }
            match decoded {
                Some(DecodedKey::Unicode(c)) => crate::shell::handle_char(c),
                Some(DecodedKey::RawKey(KeyCode::ArrowLeft)) => crate::shell::handle_char('\u{2190}'),
                Some(DecodedKey::RawKey(KeyCode::ArrowRight)) => crate::shell::handle_char('\u{2192}'),
                Some(DecodedKey::RawKey(KeyCode::ArrowUp)) => crate::shell::handle_char('\u{2191}'),
                Some(DecodedKey::RawKey(KeyCode::ArrowDown)) => crate::shell::handle_char('\u{2193}'),
                _ => {}
            }
        }
    }
}

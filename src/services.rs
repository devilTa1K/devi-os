//! Six note slots and a bounded, one-way mailbox. No user pointers here.
//! Accessed with interrupts off on the single-CPU kernel.
use spin::Mutex;

pub type Slots = [[u8; 64]; 6];
static NOTES: Mutex<Slots> = Mutex::new([[0; 64]; 6]);

#[cfg(feature = "notes-disk")]
pub fn mount() {
    if let Some(slots) = crate::disk::mount() {
        *NOTES.lock() = slots;
    }
}

pub fn status() -> &'static [u8] {
    #[cfg(feature = "notes-disk")]
    { crate::disk::status() }
    #[cfg(not(feature = "notes-disk"))]
    { b"RAM only: lost on reboot" }
}

fn slot(id: u8) -> Option<usize> {
    if (b'1'..=b'6').contains(&id) { Some((id - b'1') as usize) } else { None }
}

pub fn read(buf: &mut [u8; 64]) -> Option<usize> {
    let index = slot(buf[0])?;
    let row = x86_64::instructions::interrupts::without_interrupts(|| NOTES.lock()[index]);
    let n = row[0] as usize;
    buf[..n].copy_from_slice(&row[1..1 + n]);
    Some(n)
}

pub fn write(packet: &[u8]) -> Option<usize> {
    let (&id, data) = packet.split_first()?;
    let idx = slot(id)?;
    if data.len() > 63 || !printable(data) { return None; }
    let mut guard = NOTES.lock();
    let mut next = *guard;
    next[idx] = [0; 64];
    next[idx][0] = data.len() as u8;
    next[idx][1..1 + data.len()].copy_from_slice(data);
    #[cfg(feature = "notes-disk")]
    crate::disk::commit(&next)?;
    *guard = next;
    Some(0)
}

fn printable(data: &[u8]) -> bool {
    data.iter().all(|b| (32..=126).contains(b))
}

struct Mailbox {
    messages: [[u8; 64]; 8],
    head: usize,
    count: usize,
}

// Every login/logout starts an empty channel. Only applications launched
// by this console session with the proper directional grant can use it.
// No application-supplied channel IDs or thread IDs are accepted.
const EMPTY:Mailbox=Mailbox{messages:[[0;64];8],head:0,count:0};
static MAIL: Mutex<Mailbox> = Mutex::new(EMPTY);
static MEMBERS:Mutex<[bool;250]>=Mutex::new([false;250]);

pub fn reset_channel() {
    x86_64::instructions::interrupts::without_interrupts(|| {
        *MAIL.lock()=EMPTY;
        MEMBERS.lock().fill(false);
    });
}

pub fn bind_channel(tid:usize) {
    if let Some(member)=MEMBERS.lock().get_mut(tid) {*member=true;}
}

pub fn channel_active(tid:usize)->bool {
    MEMBERS.lock().get(tid)==Some(&true) && crate::shell::channel_active()
}

pub fn send(sender: u8, msg: &[u8]) -> Option<usize> {
    if !channel_active(sender as usize) || msg.is_empty() || msg.len() > 63 || !printable(msg) { return None; }
    let mut q = MAIL.lock();
    if q.count == q.messages.len() { return None; }
    let tail = (q.head + q.count) % q.messages.len();
    let row = &mut q.messages[tail];
    row[0] = sender;
    row[1..1 + msg.len()].copy_from_slice(msg);
    q.count += 1;
    Some(0)
}

pub fn receive(tid:usize, buf: &mut [u8;64])->Option<usize> {
    if !channel_active(tid) {return None;}
    let mut q = MAIL.lock();
    if q.count == 0 { return None; }
    let head = q.head;
    *buf = q.messages[head];
    q.messages[head] = [0; 64];
    q.head = (head + 1) % q.messages.len();
    q.count -= 1;
    Some(1 + buf[1..].iter().take_while(|&&b| b != 0).count())
}

//! Three-byte PS/2 packet decoder, independent of hardware.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Motion { pub dx: i32, pub dy: i32, pub buttons: u8 }
pub struct Decoder { packet: [u8; 3], used: usize }
impl Decoder {
    pub const fn new() -> Self { Self { packet: [0; 3], used: 0 } }
    pub fn feed(&mut self, byte: u8) -> Option<Motion> {
        if self.used == 0 && byte & 8 == 0 { return None; }
        self.packet[self.used] = byte;
        self.used += 1;
        if self.used < 3 { return None; }
        self.used = 0;
        let [flags, x, y] = self.packet;
        let signed = |v: u8, bit: u8| v as i32 - if flags & bit != 0 { 256 } else { 0 };
        Some(Motion {
            dx: if flags & 64 == 0 { signed(x,16) } else { 0 },
            dy: if flags & 128 == 0 { -signed(y,32) } else { 0 },
            buttons: flags & 7,
        })
    }
}

#[test]
fn packets() {
    let mut d = Decoder::new();
    let mut decode = |seq: &[u8]| seq.iter().filter_map(|&b| d.feed(b)).last();
    assert_eq!(decode(&[0, 1, 0x39, 255, 200]), Some(Motion{dx:-1, dy:56, buttons:1}));
    assert_eq!(decode(&[0x08, 200, 42]), Some(Motion{dx:200, dy:-42, buttons:0}));
    assert_eq!(decode(&[0xca, 1, 1]), Some(Motion{dx:0, dy:0, buttons:2}));
    assert_eq!(decode(&[8, 0]), None);
    assert_eq!(decode(&[0]), Some(Motion{dx:0, dy:0, buttons:0}));
}

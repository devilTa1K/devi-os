//! Give desktop workloads priority over the synthetic ring-3 boot loops.
//! Kernel tasks (including the reaper) and manifest programs retain full turns.
#[derive(Default)]
pub struct Rotation {
    cursor: usize,
    round: usize,
}

impl Rotation {
    // Thread zero is always alive and never a demo. An input boost does not
    // call next(), so it cannot rewind the round or starve the last thread.
    pub fn next(&mut self, count: usize, graphics: bool,
                state: impl Fn(usize) -> (bool, bool)) -> usize {
        for _ in 0..count {
            self.cursor = (self.cursor + 1) % count;
            if self.cursor == 0 { self.round = self.round.wrapping_add(1); }
            let (dead, demo) = state(self.cursor);
            if dead { continue; }
            // Spread demo IDs across eight rotations instead of dispatching
            // all the CPU-bound examples back to back every eighth round.
            if graphics && demo && self.cursor % 8 != self.round % 8 { continue; }
            return self.cursor;
        }
        0
    }
}

#[test]
fn demo_budget_and_live_tasks() {
    for graphics in [false, true] {
        let mut rotation = Rotation::default();
        let mut turns = [0; 20];
        for _ in 0..16 {
            loop {
                let id = rotation.next(turns.len(), graphics, |i| (i == 6, (1..=16).contains(&i)));
                turns[id] += 1;
                if id == 0 { break; }
            }
        }
        for (id, n) in turns.into_iter().enumerate() {
            let expected = if id == 6 { 0 }
                else if graphics && (1..=16).contains(&id) { 2 }
                else { 16 };
            assert_eq!(n, expected, "thread {id}");
        }
    }
}

#[test]
fn new_app_after_demo_and_counter_wrap() {
    let mut r = Rotation { cursor: 1, round: usize::MAX };
    assert_eq!(r.next(2, true, |_| (false, false)), 0);
    assert_eq!(r.next(3, true, |i| (false, i == 1)), 2);
    assert_eq!(r.next(3, true, |i| (i != 0, false)), 0);
}

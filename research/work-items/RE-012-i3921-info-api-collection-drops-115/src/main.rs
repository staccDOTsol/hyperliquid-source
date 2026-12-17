// The release comparison emits objects only. Tests use the host allocator.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        fn mallocx(n: usize, flags: i32) -> *mut u8;
        fn sdallocx(p: *mut u8, n: usize, flags: i32);
    }
    struct Alloc;
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            mallocx(l.size(), flags(l))
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sdallocx(p, l.size(), flags(l))
        }
    }
    fn flags(l: Layout) -> i32 {
        if l.align() <= 8 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    #[global_allocator]
    static A: Alloc = Alloc;
}
use std::collections::{BTreeMap, VecDeque};
type Token = u64;
#[repr(C)]
pub struct Balance {
    pub basis: f64,
    pub value: f64,
}
#[repr(C)]
pub struct State {
    pub borrow: Option<Balance>,
    pub supply: Option<Balance>,
}
pub enum TokenStates {
    Ring(VecDeque<(Token, State)>),
    Tree(BTreeMap<Token, State>),
}
#[repr(C)]
pub struct Health {
    pub factor: Option<f64>,
    pub states: TokenStates,
    pub health: f64,
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Health> as unsafe fn(*mut Health));
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn response_layout() {
        assert_eq!(offset_of!(Health, states), 16);
        assert_eq!(offset_of!(Health, health), 48);
        assert_eq!(size_of::<(Token, State)>(), 56);
        assert_eq!(offset_of!(State, supply), 24);
        assert_eq!(offset_of!(Balance, value), 8);
    }
    #[test]
    fn both_collections() {
        for count in [0, 1, 24] {
            let rows = || {
                (0..count).map(|key| {
                    (
                        key,
                        State {
                            borrow: None,
                            supply: Some(Balance {
                                basis: 0.,
                                value: 1.,
                            }),
                        },
                    )
                })
            };
            let mut ring: VecDeque<_> = rows().collect();
            if count > 0 {
                let first = ring.pop_front().unwrap();
                ring.push_back(first);
            }
            for states in [TokenStates::Tree(rows().collect()), TokenStates::Ring(ring)] {
                drop(std::hint::black_box(Health {
                    factor: None,
                    states,
                    health: 0.,
                }));
            }
        }
    }
}

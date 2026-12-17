#![forbid(unsafe_code)]
//! Instantiate the same generic entry points with both dynamic and fixed keys.
use info_outcomes::{wire::*, *};
use serde::Serialize;
use std::hint::black_box;
fn main() {
    extend(&mut black_box(vec![]), black_box(&[1, 2]));
    let mut buf = Vec::new();
    let w = &mut serde_json::Serializer::new(&mut buf);
    macro_rules! field { ($($t:ty),*) => { $(entry(w,black_box("key"),black_box(&<$t>::default())).unwrap();)* } }
    field!(
        u64,
        String,
        [Side; 2],
        Token,
        Option<String>,
        Scale,
        Vec<Outcome>,
        Vec<Deployer>,
        Vec<Question>,
        Vec<u64>
    );
    fields(
        w,
        black_box("quoteToken"),
        black_box(&<[Token; 4]>::default()),
    )
    .unwrap();
    fields(
        w,
        black_box("venue"),
        black_box(&<[Option<String>; 4]>::default()),
    )
    .unwrap();
    for _ in 0..3 {
        black_box(OutcomeMeta::default())
            .serialize(&mut *w)
            .unwrap();
        black_box(Outcome::default()).serialize(&mut *w).unwrap();
    }
}

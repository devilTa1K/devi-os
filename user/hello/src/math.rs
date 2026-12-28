// Signed decimal operands. Accumulate negatives directly so MIN is accepted.
fn number(input: &[u8]) -> Option<(i64, &[u8])> {
    let input = input.trim_ascii_start();
    let negative = input.first() == Some(&b'-');
    let mut rest = match input {
        [b'-' | b'+', tail @ ..] => tail,
        _ => input,
    };
    let mut value = 0i64;
    let mut any = false;
    while let Some(&b) = rest.first() {
        if !b.is_ascii_digit() { break; }
        let digit = (b - b'0') as i64;
        value = value.checked_mul(10)?.checked_add(if negative { -digit } else { digit })?;
        rest = &rest[1..];
        any = true;
    }
    any.then_some((value, rest.trim_ascii_start()))
}

pub fn calculate(input: &[u8]) -> Option<i64> {
    let (a, rest) = number(input)?;
    let (&op, tail) = rest.split_first()?;
    let (b, extra) = number(tail)?;
    if !extra.is_empty() { return None; }
    match op {
        b'+' => a.checked_add(b),
        b'-' => a.checked_sub(b),
        b'*' => a.checked_mul(b),
        b'/' => a.checked_div(b),
        b'%' => a.checked_rem(b),
        _ => None,
    }
}

pub fn decimal(value: i64, out: &mut [u8; 20]) -> &[u8] {
    let mut n = value.unsigned_abs();
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    if value < 0 { i -= 1; out[i] = b'-'; }
    &out[i..]
}

#[test]
fn arithmetic() {
    assert_eq!(calculate(b" -6 * -7 "), Some(42));
    assert_eq!(calculate(b"1--2"), Some(3));
    assert_eq!(calculate(b"-9/2"), Some(-4));
    assert_eq!(calculate(b"9%5"), Some(4));
    assert_eq!(calculate(b"-9223372036854775808+0"), Some(i64::MIN));
    assert_eq!(decimal(i64::MIN, &mut [0; 20]), b"-9223372036854775808");
    for bad in ["", "1/0", "2%0", "3+2x", "1+", "9223372036854775807+1", "-9223372036854775808/-1"] {
        assert_eq!(calculate(bad.as_bytes()), None);
    }
}

//! Reads gzip and zlib data. A server can send damaged data, and the reason of the failed check then has the words of zlib.
use flate2::Crc;

type Step<T> = std::result::Result<T, Stop>;
pub(crate) enum Stop {
    /// The data ends here. The part before it counts.
    End,
    /// The text is longer than allowed.
    Long,
    Bad(&'static str),
}
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    hold: u32,
    count: u32,
}
impl Bits<'_> {
    fn take(&mut self, count: u32) -> Step<u32> {
        while self.count < count {
            self.hold |= u32::from(*self.data.get(self.at).ok_or(Stop::End)?) << self.count;
            self.at += 1;
            self.count += 8;
        }
        let value = self.hold & ((1u32 << count) - 1);
        self.hold >>= count;
        self.count -= count;
        Ok(value)
    }
    fn byte(&mut self) -> Step<u8> {
        let byte = *self.data.get(self.at).ok_or(Stop::End)?;
        self.at += 1;
        Ok(byte)
    }
    /// Goes to the start of the next byte.
    fn align(&mut self) {
        (self.hold, self.count) = (0, 0);
    }
}
/// A code of Huffman: how many codes each length has, and the symbols in order.
struct Code {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Code {
    /// The second value is above 0 when codes are left over, and below 0 when there are too many.
    fn new(lengths: &[u8]) -> (Code, i32) {
        let mut counts = [0u16; 16];
        for &length in lengths {
            counts[usize::from(length)] += 1;
        }
        let mut left = 1i32;
        for &count in &counts[1..] {
            left = left * 2 - i32::from(count);
            if left < 0 {
                break;
            }
        }
        let mut starts = [0usize; 16];
        for length in 1..15 {
            starts[length + 1] = starts[length] + usize::from(counts[length]);
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (symbol, &length) in lengths.iter().enumerate().filter(|(_, length)| **length > 0) {
            symbols[starts[usize::from(length)]] = symbol as u16;
            starts[usize::from(length)] += 1;
        }
        (Code { counts, symbols }, left)
    }
    fn read(&self, bits: &mut Bits, bad: &'static str) -> Step<usize> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for &count in &self.counts[1..] {
            code |= bits.take(1)? as i32;
            let count = i32::from(count);
            if code - count < first {
                return self.symbols.get((index + code - first) as usize).map(|symbol| usize::from(*symbol)).ok_or(Stop::Bad(bad));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(Stop::Bad(bad))
    }
}
fn blocks(bits: &mut Bits, out: &mut Vec<u8>, start: usize, max: usize) -> Step<()> {
    const LENGTHS: [(u16, u8); 29] = [(3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 1), (13, 1), (15, 1), (17, 1), (19, 2), (23, 2), (27, 2), (31, 2), (35, 3), (43, 3), (51, 3), (59, 3), (67, 4), (83, 4), (99, 4), (115, 4), (131, 5), (163, 5), (195, 5), (227, 5), (258, 0)];
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    loop {
        let last = bits.take(1)? == 1;
        let (lengths, distances) = match bits.take(2)? {
            0 => {
                bits.align();
                let size = [bits.byte()?, bits.byte()?, bits.byte()?, bits.byte()?];
                let count = u16::from_le_bytes([size[0], size[1]]);
                if count != !u16::from_le_bytes([size[2], size[3]]) {
                    return Err(Stop::Bad("invalid stored block lengths"));
                }
                for _ in 0..count {
                    out.push(bits.byte()?);
                }
                if out.len() > max {
                    return Err(Stop::Long);
                }
                if last {
                    return Ok(());
                }
                continue;
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                (Code::new(&lengths).0, Code::new(&[5; 32]).0)
            }
            2 => {
                let (literals, distances, count) = (bits.take(5)? as usize + 257, bits.take(5)? as usize + 1, bits.take(4)? as usize + 4);
                if literals > 286 || distances > 30 {
                    return Err(Stop::Bad("too many length or distance symbols"));
                }
                let mut lengths = [0u8; 19];
                for &at in &ORDER[..count] {
                    lengths[at] = bits.take(3)? as u8;
                }
                let (code, left) = Code::new(&lengths);
                if left != 0 {
                    return Err(Stop::Bad("invalid code lengths set"));
                }
                let mut lengths = Vec::with_capacity(320);
                while lengths.len() < literals + distances {
                    let (value, count) = match code.read(bits, "invalid code lengths set")? {
                        symbol @ 0..=15 => (symbol as u8, 1),
                        16 => match lengths.last() {
                            Some(&length) => (length, 3 + bits.take(2)?),
                            None => return Err(Stop::Bad("invalid bit length repeat")),
                        },
                        17 => (0, 3 + bits.take(3)?),
                        _ => (0, 11 + bits.take(7)?),
                    };
                    if lengths.len() + count as usize > literals + distances {
                        return Err(Stop::Bad("invalid bit length repeat"));
                    }
                    lengths.resize(lengths.len() + count as usize, value);
                }
                if lengths[256] == 0 {
                    return Err(Stop::Bad("invalid code -- missing end-of-block"));
                }
                // One code of one bit may stand alone. Any other set must be complete.
                let whole = |lengths: &[u8], left: i32| left == 0 || left > 0 && lengths.iter().all(|length| *length < 2) && lengths.iter().filter(|length| **length == 1).count() < 2;
                let (first, left) = Code::new(&lengths[..literals]);
                if !whole(&lengths[..literals], left) {
                    return Err(Stop::Bad("invalid literal/lengths set"));
                }
                let (second, left) = Code::new(&lengths[literals..]);
                if !whole(&lengths[literals..], left) {
                    return Err(Stop::Bad("invalid distances set"));
                }
                (first, second)
            }
            _ => return Err(Stop::Bad("invalid block type")),
        };
        loop {
            let symbol = lengths.read(bits, "invalid literal/length code")?;
            if symbol < 256 {
                out.push(symbol as u8);
            } else if symbol == 256 {
                break;
            } else {
                let &(base, extra) = LENGTHS.get(symbol - 257).ok_or(Stop::Bad("invalid literal/length code"))?;
                let length = usize::from(base) + bits.take(extra.into())? as usize;
                let symbol = distances.read(bits, "invalid distance code")?;
                let distance = match symbol {
                    0..4 => symbol + 1,
                    4..30 => {
                        let extra = symbol as u32 / 2 - 1;
                        ((2 + (symbol & 1)) << extra) + 1 + bits.take(extra)? as usize
                    }
                    _ => return Err(Stop::Bad("invalid distance code")),
                };
                if distance > out.len() - start {
                    return Err(Stop::Bad("invalid distance too far back"));
                }
                for _ in 0..length {
                    out.push(out[out.len() - distance]);
                }
            }
            if out.len() > max {
                return Err(Stop::Long);
            }
        }
        if last {
            return Ok(());
        }
    }
}
fn member(bits: &mut Bits, out: &mut Vec<u8>, gzip: bool, max: usize) -> Step<()> {
    let from = bits.at;
    let start = out.len();
    let two = u32::from(bits.byte()?) << 8 | u32::from(bits.byte()?);
    if !gzip {
        if two % 31 != 0 {
            return Err(Stop::Bad("incorrect header check"));
        }
        if two >> 8 & 15 != 8 {
            return Err(Stop::Bad("unknown compression method"));
        }
        if two >> 12 > 7 {
            return Err(Stop::Bad("invalid window size"));
        }
        if two & 32 != 0 {
            for _ in 0..4 {
                bits.byte()?;
            }
            return Err(Stop::Bad("Missing dictionary"));
        }
        blocks(bits, out, start, max)?;
        bits.align();
        let sum = u32::from_be_bytes([bits.byte()?, bits.byte()?, bits.byte()?, bits.byte()?]);
        let (mut a, mut b) = (1u32, 0u32);
        for byte in &out[start..] {
            a = (a + u32::from(*byte)) % 65521;
            b = (b + a) % 65521;
        }
        return if sum == b << 16 | a { Ok(()) } else { Err(Stop::Bad("incorrect data check")) };
    }
    if two != 0x1f8b {
        return Err(Stop::Bad("incorrect header check"));
    }
    let (method, flags) = (bits.byte()?, bits.byte()?);
    if method != 8 {
        return Err(Stop::Bad("unknown compression method"));
    }
    if flags & 0xe0 != 0 {
        return Err(Stop::Bad("unknown header flags set"));
    }
    for _ in 0..6 {
        bits.byte()?;
    }
    if flags & 4 != 0 {
        for _ in 0..u16::from_le_bytes([bits.byte()?, bits.byte()?]) {
            bits.byte()?;
        }
    }
    for flag in [8, 16] {
        while flags & flag != 0 && bits.byte()? != 0 {}
    }
    if flags & 2 != 0 {
        let mut sum = Crc::new();
        sum.update(&bits.data[from..bits.at]);
        if u16::from_le_bytes([bits.byte()?, bits.byte()?]) != sum.sum() as u16 {
            return Err(Stop::Bad("header crc mismatch"));
        }
    }
    blocks(bits, out, start, max)?;
    bits.align();
    let mut sum = Crc::new();
    sum.update(&out[start..]);
    if u32::from_le_bytes([bits.byte()?, bits.byte()?, bits.byte()?, bits.byte()?]) != sum.sum() {
        return Err(Stop::Bad("incorrect data check"));
    }
    if u32::from_le_bytes([bits.byte()?, bits.byte()?, bits.byte()?, bits.byte()?]) != sum.amount() {
        return Err(Stop::Bad("incorrect length check"));
    }
    Ok(())
}
/// The text of data that is packed with gzip or zlib. Data that ends too early gives the part that is there, as on Node.
pub(crate) fn unpack(data: &[u8], max: usize) -> Step<Vec<u8>> {
    let mut out = Vec::new();
    let mut bits = Bits { data, at: 0, hold: 0, count: 0 };
    let gzip = data.first() == Some(&0x1f);
    loop {
        match member(&mut bits, &mut out, gzip, max) {
            // More data after a part of gzip is one more part. Zeros at the end are only padding.
            Ok(()) if gzip && data.get(bits.at).is_some_and(|byte| *byte != 0) => {}
            Ok(()) | Err(Stop::End) => return if out.len() > max { Err(Stop::Long) } else { Ok(out) },
            Err(stop) => return Err(stop),
        }
    }
}

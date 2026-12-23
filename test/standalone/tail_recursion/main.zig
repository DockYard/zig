//! LLVM turns a recursive call at the end of a function into a loop. It must not move a read above
//! the recursive call which writes what it reads, and one such read must not cost the function's
//! other recursive calls their loop.

threadlocal var calls: u64 = 1;

noinline fn sum(n: u64, rest: u64) u64 {
    if (n == 0) {
        calls += 1;
        return rest;
    }
    // The read of `calls` stays after this call ...
    if (n == 1) return sum(0, 1) +% calls +% rest;
    // ... and this call becomes a loop.
    return sum(n - 1, rest +% n);
}

pub fn main() !void {
    const n = 20_000_000; // one stack frame for each would need hundreds of megabytes
    if (sum(n, 0) != n * (n + 1) / 2 + 2) return error.WrongSum;
}

from __future__ import annotations


MASK64 = (1 << 64) - 1


class SplitMix64:
    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return (value ^ (value >> 31)) & MASK64

    def uniform_u32(self, bound: int) -> int:
        if bound <= 0:
            raise ValueError("uniform bound must be positive")
        limit = MASK64 - (MASK64 % bound)
        value = self.next()
        while value >= limit:
            value = self.next()
        return value % bound


def mix_seed(seed: int, a: int, b: int = 0, c: int = 0) -> int:
    mixed = (
        seed
        ^ ((a * 0x9E3779B97F4A7C15) & MASK64)
        ^ ((b * 0xBF58476D1CE4E5B9) & MASK64)
        ^ ((c * 0x94D049BB133111EB) & MASK64)
    )
    return SplitMix64(mixed).next()

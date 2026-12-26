# Changelog

## 0.2.0

Policies and suites that used to pass may now fail. These change behaviour.

- A violation returned as allow (`SET_VIOLATION`, R0 = 0) fails tests and conservation bounds, and the fuzzer counts it as a block.
- The VM returns an error unless the policy reaches `HALT`. It also errors on an unknown syscall, stack underflow, a register above R15 and memory out of range. These were silently ignored.
- No inputs, or a suite with no cases, fails.
- Suite files with unknown keys, or an `expected` or bound that cannot be read, are rejected. They were ignored or defaulted.
- The assembler rejects `MOVI` outside 0 to 65535 (`-1` became 65535, `70000` was cut), `MOVI` of a label or nothing, and jump offsets that do not fit 16 bits.
- Opcode coverage counts executed instructions, not every byte of the program.
- Truncating long fuzz text no longer panics on a multi-byte character.
- The fuzzer orders `input_ranges` by name, so a seed repeats.

### Added

- `PolicyVm::executed_opcodes`.

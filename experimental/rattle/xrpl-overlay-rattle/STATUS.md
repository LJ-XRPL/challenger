# xrpl-overlay-rattle — status

Experimental, research-only. Not part of the Cargo workspace; nothing here is committed or pushed,
and `crates/xrpl-overlay` does not use it.

**State (2026-12-20): everything below is proved.** `bazel test //...` exits 0 with no `unproved`,
`proved = False` or `axioms` in `BUILD.bazel` and no hole in any proof. The 9 run-time tests pass,
and the prover refuses all 50 mutants of `mutants.sh`.

It is a verified model of the header codec and frame walk of `crates/xrpl-overlay/src/framing.rs`,
written from scratch in Rattle. It is not that file: see [Differences](#differences-from-framingrs).

## Layout

| Path | What it is |
|---|---|
| `src/lib.rt` | Crate root. `#![total]` for the whole crate. |
| `src/framing.rt` | The header codec: limits, `decode_header`, `encode_header`, `encode_compressed_header`. |
| `src/stream.rt` | The walk over a receive buffer: `next_frame`, `advance`, `scan`. |
| `src/theorems.rt` | Five functions that compose the two, whose `ensures` are the round-trip laws. |
| `src/tests.rt` | Nine run-time tests (Rust dialect, `#[partial]`, compiled only for `bazel test`). |
| `specs/Lib.antt` | The definitions that the contracts are stated in (137 lines). **This is what to read to judge the claims.** |
| `proofs/` | `Invariants.antt` (the one loop), `Lib.antt` (default tactic and two hand-answered goals), and the theorems of `Masks.antt`, `Framing.antt` and `Stream.antt`. |
| `mutants.sh` | The mutation check. |

All of `src/` but the tests is plain Rattle, with no dialect: `+`, `-`, `[i]`, `&a[i..]` and `as`
are proof goals and nothing checks them at run time. There is no `#![targets(..)]` line, so each
proof holds for a 32-bit `usize` as well as a 64-bit one. The crate depends only on Rattle's
`core`, and allocates nothing.

## The specification (`specs/Lib.antt`)

A buffer is a list of natural numbers, and a slice of `u8` is such a list with every element
below 256.

| Name | Meaning |
|---|---|
| `cap t` | The largest payload of message type `t`: 1 KiB for `mtPING` (3) and `mtREPLAY_DELTA_REQ` (59), 16 MiB for types 32, 42, 60 and 64, 1 MiB for types 2, 30, 31, 56, 58 and 63, and 64 KiB for every other code |
| `fits t n h` | Length `n` is within `cap t`. For `mtPING`, the header length `h` counts too. |
| `be16`, `be32` | Two and four bytes as a big-endian number |
| `plen`, `mtype`, `ulen` | The fields of a header: the low 2 bits of byte 0 and bytes 1 to 3; bytes 4 and 5; bytes 6 to 9 |
| `decode buf` | What the front of `buf` holds, by cases (below) |
| `header p t`, `compressed_header p u t` | The 6 and the 10 bytes of a header |
| `encodable t p`, `encodable_compressed t p u` | The lengths that the encoders accept: at most 26 bits, and within `cap t` |
| `step buf at` | What is at cursor `at`: the header of `drop at buf`, and whether its payload is all there |
| `reach buf n` | The cursor after `n` whole frames from the start of `buf`, or `None` if it has fewer |

`decode buf` is:

| Buffer | Result |
|---|---|
| empty | `NeedMore` |
| byte 0 from 0 to 3, fewer than 6 bytes | `NeedMore` |
| byte 0 from 0 to 3, 6 bytes or more | `Ready false (plen buf) 0 (mtype buf)` if the length fits its type, else `Oversize` |
| byte 0 from 144 to 147 (`0x90` to `0x93`), fewer than 10 bytes | `NeedMore` |
| byte 0 from 144 to 147, 10 bytes or more | `Ready true (plen buf) (ulen buf) (mtype buf)` if both lengths fit, else `Oversize` |
| any other byte 0 | `Malformed` |

The code tests byte 0 with the masks of `rippled` (`0x80`, `0xF0`, `0x0C`, `0xFC`, `0x03`), and
the specification names ranges. `proofs/Masks.antt` shows that they agree, by running all 256
bytes.

## What is proved of the code

Every function of `framing.rt`, `stream.rt` and `theorems.rt` is proved **total**: it terminates,
and no bounds check, overflow, division or cast in it can go wrong, for all inputs. Each is also
proved to meet its contract.

### `framing`

| Function | Proved contract |
|---|---|
| `max_payload_len(code: u16) -> u32` | `result ≡ cap code` |
| `fits(code, len, header_len) -> bool` | `result ≡ fits code len header_len`, computed in `u64` so that the sum can't overflow |
| `be16`, `be32` | `result ≡ be16 a b`, `result ≡ be32 a b c d` |
| `decode_header(buf: &[u8]) -> Decoded` | `value`: `result ≡ decode buf`. `bounded`: for a `Ready c p u t`, `p ≤ cap t`, `u ≤ cap t`, `cap t ≤ 16 MiB` and header plus payload `≤ 64 MiB`. `short`: `NeedMore` only if fewer than 10 bytes are there. `enough`: never `NeedMore` with 10 bytes or more. `stable`: for any bytes `more`, a result other than `NeedMore` is also `decode (buf ++ more)`. |
| `encode_header(payload_len: u32, msg_type: u16, out: &mut [u8; 6]) -> bool` | `verdict`: `result ≡ encodable msg_type payload_len`. `bytes`: on `true`, `out.new ≡ header payload_len msg_type`. `decodes`: on `true`, for any list `rest`, `decode (out.new ++ rest) ≡ Ready false payload_len 0 msg_type`. `kept`: on `false`, `out` is unchanged. |
| `encode_compressed_header(payload_len, uncompressed_len, msg_type, out: &mut [u8; 10]) -> bool` | The same four clauses, with `encodable_compressed`, `compressed_header` and `Ready true payload_len uncompressed_len msg_type` |

### `stream`

| Function | Proved contract |
|---|---|
| `next_frame(buf: &[u8], pos: usize) -> Step`, given `pos ≤ length buf` | `value`: `result ≡ step buf pos`. `progress`: a `Frame s e t` has `s ≡ pos + 6`, `s ≤ e`, `e ≤ length buf` and `e - s ≤ 16 MiB`. |
| `advance(buf: &[u8], pos: usize) -> usize`, given `pos ≤ length buf` | `monotone`: `pos ≤ result ≤ length buf`. `progress`: over a frame that ends at `e`, `result ≡ e` and `pos + 6 ≤ result`. `stays`: with no whole frame at the cursor, `result ≡ pos`. |
| `scan(buf: &[u8]) -> (usize, usize, Step)`, as `(frames, consumed, stop)` | `bound`: `consumed ≤ length buf`. `progress`: `6 * frames ≤ consumed`. `chain`: `reach buf frames ≡ Some consumed`. `stop`: `stop ≡ step buf consumed`, and it delivers no frame. `most`: `reach buf (frames + 1) ≡ None`. |

`scan` is the only loop. Its measure is `length buf - pos`, which falls on each turn because a
frame's end is at least 6 bytes past the cursor and inside the buffer. That is the proof that
there is no endless or zero-progress walk, for any bytes at all.

### `theorems`

| Function | Proved law |
|---|---|
| `header_round_trip(payload_len, msg_type) -> Decoded`, given `encodable` | Encoding and then decoding gives `Ready false payload_len 0 msg_type` |
| `compressed_header_round_trip(payload_len, uncompressed_len, msg_type) -> Decoded`, given `encodable_compressed` | Encoding and then decoding gives `Ready true payload_len uncompressed_len msg_type` |
| `reencode(buf: &[u8], out: &mut [u8; 6]) -> bool` | `same`: on `true`, `out.new ≡ take 6 buf`. `accepted`: if `decode buf` is a `Ready false ..`, the result is `true`. |
| `reencode_compressed(buf: &[u8], out: &mut [u8; 10]) -> bool` | The same with `take 10 buf` and `Ready true ..` |
| `header_alone(payload_len, msg_type) -> Step`, given `encodable` | With only the six header bytes buffered, the walk delivers an empty payload (`Frame 6 6 msg_type`) and waits (`Pending`) for any longer one |

## Theorems about the specification

These are about `decode`, `step` and `reach` themselves, for all lists. They reach the code
through the `value` clauses above.

`proofs/Framing.antt`:

| Theorem | Statement |
|---|---|
| `decode_stable` | `decode buf ≢ NeedMore → decode (buf ++ more) ≡ decode buf` |
| `need_more_short` | `decode buf ≡ NeedMore → length buf < 10` |
| `ready_bounded` | `decode buf ≡ Ready c p u t →` the header is all in `buf`, `p ≤ cap t`, `u ≤ cap t`, `cap t ≤ 16777216`, and `header_len c + p ≤ 67108864` |
| `decode_header_bytes` | `encodable t p ≡ true → decode (header p t ++ rest) ≡ Ready false p 0 t` |
| `decode_compressed_bytes` | `encodable_compressed t p u ≡ true → decode (compressed_header p u t ++ rest) ≡ Ready true p u t` |
| `ready_plain` | For a list of bytes, `decode buf ≡ Ready false p u t → take 6 buf ≡ header p t`, `u ≡ 0` and `encodable t p ≡ true` |
| `ready_packed` | For a list of bytes, `decode buf ≡ Ready true p u t → take 10 buf ≡ compressed_header p u t` and `encodable_compressed t p u ≡ true` |
| `header_injective` | Two encodable `(p, t)` with the same `header` are equal |
| `decode_injective` | Two lists of bytes that decode to the same `Ready false p u t` have the same first six bytes |

`proofs/Stream.antt`:

| Theorem | Statement |
|---|---|
| `frame_step` | From a cursor `at ≤ length buf`, a frame's end `e` has `at + 6 ≤ e ≤ length buf` |
| `step_stable` | `at ≤ length buf → step buf at ≢ Pending → step (buf ++ more) at ≡ step buf at` |
| `reach_bound` | `reach buf n ≡ Some e → 6 * n ≤ e ≤ length buf` |
| `reach_none` | `reach buf n ≡ None → reach buf (suc n) ≡ None` |
| `reach_stable` | `reach buf n ≡ Some e → reach (buf ++ more) n ≡ Some e` |
| `encoded_frame_step` | `encodable t p ≡ true → length payload ≡ p → step (header p t ++ (payload ++ rest)) 0 ≡ Frame 6 (6 + p) t` |

## The four claims that were asked for

**Round trip, and one to one.** `decode_header_bytes` and `ready_plain` are the two directions
for the 6-byte header, and `decode_compressed_bytes` and `ready_packed` for the 10-byte one.
Together they say that `header` is a bijection between the encodable pairs `(p, t)` and the
6-byte strings that decode to an uncompressed `Ready`, with `decode` as its inverse; likewise for
`compressed_header` and triples `(p, u, t)`. The compiled code has both directions as contracts:
`encode_header.decodes` and `theorems::reencode`.

**The size limit.** A header is `Ready` only with its lengths within `cap` of its type, and no
`cap` is over 16 MiB. So a header and its payload are at most 16 MiB + 10 bytes, which is under
the 64 MiB that was asked (`MAX_MESSAGE_SIZE`). The limit is enforced from the header alone,
before any payload is buffered: `decode_header.bounded`, `next_frame.progress`, `ready_bounded`.
The 26-bit field could state up to 64 MiB - 1, and every such length over its type's limit is
`Oversize`.

**No read out of bounds.** Totality of `decode_header`, `next_frame`, `advance` and `scan` for
every slice, of any length and content, covers each `buf[i]` and `&buf[pos..]`. The result is
one of `NeedMore`, `Ready`, `Oversize` and `Malformed`, and exactly the one that `decode` gives.
For fragments: `NeedMore` is never said of 10 bytes or more, and by `decode_stable`,
`step_stable` and `reach_stable` whatever was decided on a prefix of the stream stays decided,
at the same cursors, as more bytes arrive.

**Progress.** `scan.bound` is `consumed ≤ buf.len()`, `advance.monotone` is
`pos ≤ result ≤ buf.len()`, and a delivered frame moves the cursor by at least 6 bytes
(`next_frame.progress`, `scan.progress`, `reach_bound`). So a buffer of `n` bytes yields at most
`n / 6` frames, and `scan` is proved to terminate.

## `bazel test` result

On the Linux build host, with Rattle at `$HOME/rattle` and this directory copied beside it:

```
$ bazel test //...
INFO: Build completed successfully
//:xrpl_overlay_test                                                     PASSED

Executed 1 out of 1 test: 1 test passes.
```

A build verifies the whole crate, tests included, before the tests run. It takes about 4 minutes
after Rattle's own libraries are built. The test log:

```
ok      xrpl_overlay::tests::header_round_trips
ok      xrpl_overlay::tests::unknown_message_type_round_trips
ok      xrpl_overlay::tests::compressed_header_round_trips
ok      xrpl_overlay::tests::truncated_headers_need_more
ok      xrpl_overlay::tests::invalid_markers_are_malformed
ok      xrpl_overlay::tests::ping_limit_counts_the_header
ok      xrpl_overlay::tests::limits_are_per_message_type
ok      xrpl_overlay::tests::fragments_deliver_each_frame_once
ok      xrpl_overlay::tests::the_walk_stops_at_a_bad_frame
9 passed, 0 failed
```

The tests use the vectors of `framing.rs`'s own tests, and add every truncation of both headers,
all 256 first bytes, a two-frame stream fed one byte at a time, and walks that stop at a
malformed, an oversized and a compressed frame.

## Mutation check

`./mutants.sh` makes 50 one-line changes, one at a time, and runs the prover on each. All 50 are
refused:

| Mutants | Where | Examples |
|---|---|---|
| 1 to 21 | `src/framing.rt` | Each mask and length test of the decoder off by a bit or a byte; a header read from too few bytes; a limit raised, dropped or made strict; a byte of either encoder wrong |
| 22 to 31 | `src/stream.rt` | A payload that may run past the buffer; an empty frame that does not move the cursor; a cursor that never moves; a frame counted twice |
| 32 to 38 | Contracts | Stronger claims that are false: a 16 MiB bound on header plus payload, `NeedMore` only below 6 bytes, 7 bytes for each frame |
| 39 to 43 | `specs/Lib.antt` | The specification changed under unchanged code |
| 44, 45 | `proofs/Invariants.antt` | A measure that does not fall; an invariant that is too weak |
| 46 to 50 | Theorems | False statements in `Masks.antt`, `Framing.antt` and `Stream.antt` |

```
$ ./mutants.sh
1 refused      decoder: empty-buffer test off by one (reads byte 0 of nothing)
...
50 refused      theorem: an encoded frame claimed to end at its header
refused 50, survived 0, not run 0
```

The script copies `src/`, `specs/` and `proofs/` aside first, restores the edited file after each
mutant and again on any exit, and ends by comparing the tree with the copy. A mutant whose edit
does not apply counts as a failure of the script, not as a refusal.

Two things that the check found:

- One mutant of an earlier list survived: dropping `pos ≤ length buf` from `scan`'s invariant.
  It is an equivalent mutant. That conjunct follows from the next one,
  `reach buf frames ≡ Some pos`, since a frame is delivered only if it ends inside the buffer.
  The conjunct stays, and mutant 45 now drops the `reach` conjunct instead, which is refused.
- A mutant that removed the encoder's 26-bit test was never added, for the same reason: every
  length over 26 bits is also over each type's limit, so `encodable` does not change. Mutant 21
  moves that test to a place where it matters.

Mutants run through `bazel run //:xrpl_overlay.dev`, the prover's incremental check, at about
4 seconds each. Its refusal is a refusal of the proof. Its acceptance is not a verdict, which is
why the unmutated crate is judged by `bazel test //...` alone.

## Differences from `framing.rs`

This crate was written to the same wire format and limits, but it is separate code, and nothing
here was proved about `framing.rs` itself. No differential test against it has been run.

| `framing.rs` | Here |
|---|---|
| `MessageType`, an enum with `Unknown(u16)` | The 16-bit code itself. `max_payload_len` has the same four groups, and 64 KiB for every other code. |
| `Result<Option<FrameHeader>, OverlayError>` | `Decoded`: `Ok(None)` is `NeedMore`, `PayloadTooLarge` is `Oversize`, `Framing` is `Malformed`. The error's size and limit are not carried. |
| `uncompressed_len: Option<usize>` | `uncompressed_len: u32`, which is 0 for an uncompressed header |
| `header_len` as a field | `specs.header_len`: 6 or 10, by `compressed` |
| `saturating_add` on `usize` for the ping limit | The same sum in `u64`, which can't overflow |
| `try_decode_frame` on a `BytesMut`, which splits off the payload | `next_frame` on a slice and a cursor, which returns the payload's range. `UnsupportedCompression` is `Step::Compressed`. |
| `encode_frame`, which appends header and payload to a `BytesMut` | `encode_header`, which writes the header to a `[u8; 6]`. Copying the payload is left to the caller. |
| No compressed encoder | `encode_compressed_header`, so that the compressed round trip can be stated |

By reading, both decoders check a compressed header's two lengths in the same order and refuse the
same headers. That is not proved.

## What is not claimed

- Nothing about payloads: no protobuf, no LZ4, no checksums.
- Nothing about sockets, time or memory other than the buffer that is passed in.
- That the wire format in `specs/Lib.antt` is `rippled`'s is a matter of reading its 137 lines
  against `ProtocolMessage.h`. The tests' vectors agree with `framing.rs`'s.
- Running out of stack is outside every Rattle contract.

## Reproducing

```sh
# On the Linux build host, in a copy of this directory beside $HOME/rattle
bazel test //...                      # verifies everything, then runs the 9 tests
bazel run //:xrpl_overlay.dev         # the fast check while editing
bazel run //:xrpl_overlay.tests.dev   # the same for the tests
./mutants.sh                          # the 50 mutants; `./mutants.sh 23 29` for some
```

`MODULE.bazel` names Rattle by a relative path, `../rattle/rattle`.

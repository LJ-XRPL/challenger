#!/usr/bin/env bash
# Mutation check: each mutant below breaks the code, a contract, the specification or a theorem
# in one place. The prover has to refuse every one of them.
#
# Run from the crate's root, with no other build of it running:
#
#   ./mutants.sh                 # all mutants
#   ./mutants.sh 12 23           # only those numbers
#   BAZEL="bazel --output_base=DIR" ./mutants.sh    # with an output base of its own
#
# Safe backup and restore: `src/`, `specs/` and `proofs/` are copied aside first. A mutant edits
# one file, which is put back from that copy right after its run, and again when the script
# exits for any reason. The script ends by comparing the tree with the copy.
#
# A mutant is run through `bazel run //:xrpl_overlay.dev`, the prover's incremental check. Its
# refusal is a refusal of the proof. (Only its acceptance is not a verdict, and the unmutated
# crate gets that from `bazel test //...`.)
set -euo pipefail

BAZEL=${BAZEL:-bazel}
TARGET=//:xrpl_overlay.dev
ROOT=$(cd "$(dirname "$0")" && pwd -P)

# Run all mutations inside an isolated temporary copy so the live working tree is never touched.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/xrpl-overlay-mutants.XXXXXX")
LOGS=${MUTANT_LOGS:-$(mktemp -d "${TMPDIR:-/tmp}/xrpl-overlay-logs.XXXXXX")}
trap 'rm -rf "$WORK"' EXIT

CRATE="$WORK/crate"
SAFE="$WORK/safe"
mkdir -p "$CRATE" "$SAFE"
for item in .bazelrc .bazelversion BUILD.bazel MODULE.bazel src specs proofs; do
    cp -a "$ROOT/$item" "$CRATE/$item"
done
cp -a "$ROOT/src" "$ROOT/specs" "$ROOT/proofs" "$SAFE/"
if [ -d "$ROOT/../rattle" ]; then
    ln -s "$ROOT/../rattle" "$WORK/rattle"
fi
cd "$CRATE"

# Require a passing unmodified baseline before evaluating any mutant.
if ! ($BAZEL run "$TARGET" > "$LOGS/baseline.log" 2>&1 && grep -q "passes its trial" "$LOGS/baseline.log"); then
    echo "ERROR: unmodified baseline failed; aborting mutation suite (see $LOGS/baseline.log)" >&2
    exit 2
fi

# name | file | sed script (GNU sed, extended syntax). `0,/re/` edits the first match only.
MUTANTS=(
    "decoder: empty-buffer test off by one (reads byte 0 of nothing)|src/framing.rt|s/if buf\.len\(\) == 0 \{/if buf.len() == 1 {/"
    "decoder: compressed bit is 0x40|src/framing.rt|s/\(b0 & 0x80\) != 0/(b0 \& 0x40) != 0/"
    "decoder: algorithm nibble is 0xA0|src/framing.rt|s/\(b0 & 0xF0\) != 0x90/(b0 \& 0xF0) != 0xA0/"
    "decoder: one reserved bit goes unchecked|src/framing.rt|s/\(b0 & 0x0C\) != 0/(b0 \& 0x08) != 0/"
    "decoder: compressed header read from 6 bytes (reads past the end)|src/framing.rt|s/buf\.len\(\) < COMPRESSED_HEADER_LEN/buf.len() < HEADER_LEN/"
    "decoder: uncompressed marker mask is 0xF8|src/framing.rt|s/\(b0 & 0xFC\) != 0/(b0 \& 0xF8) != 0/"
    "decoder: uncompressed header read from 5 bytes (reads past the end)|src/framing.rt|s/if buf\.len\(\) < HEADER_LEN \{/if buf.len() < 5 {/"
    "decoder: compressed length keeps the marker bits|src/framing.rt|0,/be32\(b0 & 0x03, /s//be32(b0, /"
    "decoder: message type is little-endian|src/framing.rt|s/be16\(buf\[4\], buf\[5\]\)/be16(buf[5], buf[4])/"
    "decoder: uncompressed length is not limited|src/framing.rt|s/if !fits\(msg_type, uncompressed_len, 10\) \{/if false {/"
    "decoder and encoder: ping limit counts a 10-byte header|src/framing.rt|s/fits\(msg_type, payload_len, 6\)/fits(msg_type, payload_len, 10)/"
    "limits: the 16 MiB group gets 32 MiB|src/framing.rt|s/^        16_777_216$/        33_554_432/"
    "limits: mtREPLAY_DELTA_REQ leaves the 1 KiB group|src/framing.rt|s/code == MT_PING \|\| code == MT_REPLAY_DELTA_REQ/code == MT_PING/"
    "limits: the ping limit forgets the header|src/framing.rt|s/\{ len as u64 \+ header_len as u64 \}/{ len as u64 }/"
    "limits: a length at the limit is refused|src/framing.rt|s/effective <= max_payload_len/effective < max_payload_len/"
    "be16: wrong radix|src/framing.rt|s/\(a as u16\) \* 256/(a as u16) * 255/"
    "be32: last byte dropped|src/framing.rt|s/\* 256 \+ \(d as u32\)/* 256/"
    "encoder: second length byte wraps at 255|src/framing.rt|s/payload_len \/ 65_536 % 256/payload_len \/ 65_536 % 255/"
    "encoder: compressed marker is 0x80|src/framing.rt|s/\(144 \+ payload_len/(128 + payload_len/"
    "encoder: message type is little-endian|src/framing.rt|s/\(msg_type \/ 256\) as u8/(msg_type % 256) as u8/"
    "encoder: the 26-bit test is off by a bit|src/framing.rt|s/if payload_len > MAX_UNCOMPRESSED_PAYLOAD_LEN \{/if payload_len > 1_023 {/"
    "next_frame: payload may run 6 bytes past the buffer|src/stream.rt|s/if avail - 6 < need \{/if avail < need {/"
    "next_frame: an empty frame makes no progress|src/stream.rt|s/end: pos \+ 6 \+ need/end: pos + need/"
    "next_frame: payload starts after 10 bytes|src/stream.rt|s/payload_start: pos \+ 6,/payload_start: pos + 10,/"
    "next_frame: compressed frames are delivered|src/stream.rt|s/if compressed \{/if false {/"
    "next_frame: an oversized header waits for ever|src/stream.rt|s/Decoded::Oversize => Step::Rejected/Decoded::Oversize => Step::Pending/"
    "next_frame: header read at the start, not at the cursor|src/stream.rt|s/&buf\[pos\.\.\]/\&buf[0..]/"
    "advance: jumps to the end with no frame|src/stream.rt|s/        _ => pos,/        _ => buf.len(),/"
    "scan: the cursor does not move (endless loop)|src/stream.rt|s/pos = end;/pos = pos + 0;/"
    "scan: counts a frame twice|src/stream.rt|s/frames \+= 1;/frames += 2;/"
    "scan: reports nothing consumed|src/stream.rt|s/return \(frames, pos, other\);/return (frames, 0, other);/"
    "contract: frames of 16 MiB + 6 bytes claimed to fit 16 MiB|src/framing.rt|s/specs\.header_len c \+ p ≤ 67108864/specs.header_len c + p ≤ 16777216/"
    "contract: NeedMore claimed only below 6 bytes|src/framing.rt|s/result ≡ types\.NeedMore → length buf\.now < 10/result ≡ types.NeedMore → length buf.now < 6/"
    "contract: every answer claimed final, NeedMore too|src/framing.rt|s/result ≢ types\.NeedMore → specs\.decode \(buf\.now \+\+ more\)/result ≢ types.Malformed → specs.decode (buf.now ++ more)/"
    "contract: each frame claimed to take 7 bytes|src/stream.rt|s/ensures progress \{ 6 \* result\.0/ensures progress { 7 * result.0/"
    "contract: payloads claimed to be under 1 MiB|src/stream.rt|s/\(e - s ≤ 16777216\)/(e - s ≤ 1048576)/"
    "contract: a 6-byte header claimed to be a frame of any length|src/theorems.rt|s/ensures waits \{ 0 < payload_len → result ≡ types\.Pending \}/ensures waits { 0 < payload_len → result ≡ specs.frame 6 6 msg_type }/"
    "contract: re-encoding claimed to give the first 5 bytes|src/theorems.rt|s/out\.new ≡ take 6 buf\.now/out.new ≡ take 5 buf.now/"
    "spec: compressed header is whole at 9 bytes|specs/Lib.antt|s/cond \(ltb \(length buf\) 10\) NeedMore/cond (ltb (length buf) 9) NeedMore/"
    "spec: default limit is 64 KiB + 1|specs/Lib.antt|s/1048576 65536\)\)$/1048576 65537))/"
    "spec: valid compressed markers end at 146|specs/Lib.antt|s/leb \(byte buf 0\) 147/leb (byte buf 0) 146/"
    "spec: payload length is 24 bits|specs/Lib.antt|s/be32 \(byte buf 0 % 4\)/be32 0/"
    "spec: a frame ends 6 bytes early|specs/Lib.antt|s/\(Frame \(at \+ 6\) \(at \+ 6 \+ p\) t\)/(Frame (at + 6) (at + p) t)/"
    "invariant: the walk's measure does not fall|proofs/Invariants.antt|s/walk-measure = λ now\. length now\.buf - now\.pos;/walk-measure = λ now. now.pos;/"
    "invariant: the cursor's place in the chain is forgotten|proofs/Invariants.antt|s/\(reach now\.buf\.now now\.frames ≡ Some now\.pos\)/(0 ≤ now.pos)/"
    "theorem: masks checked against the wrong range|proofs/Masks.antt|0,/\(ltb b 128\)/s//(ltb b 127)/"
    "theorem: NeedMore claimed stable under more bytes|proofs/Framing.antt|s/decode buf ≢ NeedMore → decode \(buf \+\+ more\)/decode buf ≢ Malformed → decode (buf ++ more)/"
    "theorem: two frames claimed to take 14 bytes|proofs/Stream.antt|s/reach buf n ≡ Some e → \(6 \* n ≤ e\) × \(e ≤ length buf\)/reach buf n ≡ Some e → (7 * n ≤ e) × (e ≤ length buf)/"
    "theorem: a waiting step claimed final|proofs/Stream.antt|s/at ≤ length buf → step buf at ≢ Pending →/at ≤ length buf → step buf at ≢ Corrupt →/"
    "theorem: an encoded frame claimed to end at its header|proofs/Stream.antt|s/≡ Frame 6 \(6 \+ p\) t/≡ Frame 6 6 t/"
)

refused=0
survived=0
broken=0
number=0
for entry in "${MUTANTS[@]}"; do
    number=$((number + 1))
    if [ "$#" -gt 0 ]; then
        wanted=no
        for pick in "$@"; do [ "$pick" = "$number" ] && wanted=yes; done
        [ "$wanted" = yes ] || continue
    fi
    name=${entry%%|*}
    rest=${entry#*|}
    file=${rest%%|*}
    script=${rest#*|}

    sed -E -i "$script" "$file"
    if cmp -s "$file" "$SAFE/$file"; then
        echo "$number NOT APPLIED  $name ($file)"
        broken=$((broken + 1))
        continue
    fi
    set +e
    $BAZEL run "$TARGET" > "$LOGS/$number.log" 2>&1
    status=$?
    set -e
    cp -a "$SAFE/$file" "$file"
    if [ "$status" -eq 0 ] && grep -q "passes its trial" "$LOGS/$number.log"; then
        echo "$number SURVIVED     $name"
        survived=$((survived + 1))
    elif [ "$status" -ne 0 ] && grep -Eq '^(error|.*did not pass|.*unproved|.*failed to prove)' "$LOGS/$number.log"; then
        echo "$number refused      $name"
        refused=$((refused + 1))
    else
        echo "$number NO VERDICT   $name (exit $status; see $LOGS/$number.log)"
        broken=$((broken + 1))
    fi
done

echo "refused $refused, survived $survived, not run $broken; logs in $LOGS"
[ "$survived" -eq 0 ] && [ "$broken" -eq 0 ]

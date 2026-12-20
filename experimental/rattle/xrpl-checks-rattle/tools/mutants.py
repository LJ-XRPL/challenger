#!/usr/bin/env python3
"""Mutation check: plant one bug at a time and expect the prover to refuse it.

Run from the crate's root. BAZEL may carry start-up options, for example
BAZEL="bazel --output_base=/tmp/bazel-checks". Exits 0 only if every mutant is refused.
"""
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BAZEL = shlex.split(os.environ.get("BAZEL", "bazel"))
CHECK, PAYCHAN, SPONSOR = "src/check.rt", "src/paychan.rt", "src/sponsor.rt"
SPECS, THEOREMS = "specs/Lib.antt", "proofs/SponsorTheorems.antt"

# (name, file, text in the verified code, the planted bug)
MUTANTS = [
    # check
    ("a check is still live at its expiration", CHECK, "        Some(exp) => now >= exp,", "        Some(exp) => now > exp,"),
    ("a check without Expiration is expired", CHECK,
     "        None => false,\n        Some(exp) => now >= exp,", "        None => true,\n        Some(exp) => now >= exp,"),
    ("cash skips the expiry check", CHECK,
     "        Ok(payout) => {\n            if has_expired(now, expiration) {",
     "        Ok(payout) => {\n            if has_expired(now, None) {"),
    ("expiry not reported for an unfunded check", CHECK,
     "        Err(why) => {\n            if has_expired(now, expiration) {",
     "        Err(why) => {\n            if has_expired(now, None) {"),
    ("deliverable takes the larger bound", CHECK,
     "    if send_max < src_liquid {\n        send_max", "    if send_max > src_liquid {\n        send_max"),
    ("exact cash over SendMax", CHECK, "    } else if amount > send_max {", "    } else if amount > src_liquid {"),
    ("exact cash without the funds check", CHECK, "    } else if src_liquid < amount {", "    } else if send_max < amount {"),
    ("exact cash of zero", CHECK, "    if amount == 0 {", "    if amount == send_max {"),
    ("flexible cash pays only the minimum", CHECK,
     "let deliver = if deliver_min > capped { deliver_min } else { capped };", "let deliver = deliver_min;"),
    ("flexible cash pays under the minimum", CHECK,
     "let deliver = if deliver_min > capped { deliver_min } else { capped };", "let deliver = capped;"),
    ("flexible cash without the funds check", CHECK,
     "    if src_liquid < deliver {\n        Err(CashError::Unfunded)\n    } else {\n        Ok(deliver)\n    }",
     "    Ok(deliver)"),
    ("flexible cash over SendMax", CHECK,
     "    if deliver_min > send_max {\n        return Err(CashError::OverSendMax);\n    }\n", ""),
    ("cash with both Amount and DeliverMin", CHECK,
     "            Some(_) => Err(CashError::Malformed),", "            Some(_) => cash_exact(a, send_max, src_liquid),"),
    ("cash that doesn't debit the writer", CHECK,
     "Ok((payout, src_liquid - payout, dst_balance + payout))", "Ok((payout, src_liquid, dst_balance + payout))"),
    ("cash that doesn't credit the destination", CHECK,
     "Ok((payout, src_liquid - payout, dst_balance + payout))", "Ok((payout, src_liquid - payout, dst_balance))"),
    ("cash without the credit overflow check", CHECK,
     "            } else if dst_balance > U64_MAX - payout {\n                Err(CashError::CreditOverflow)\n", ""),
    ("a stranger cancels a live check", CHECK, "    } else {\n        is_destination\n    }", "    } else {\n        true\n    }"),
    ("the writer can't cancel", CHECK,
     "    } else if is_source {\n        true\n", "    } else if is_source {\n        false\n"),
    ("an expired check can't be cancelled by a stranger", CHECK,
     "    if has_expired(now, expiration) {\n        true\n    } else if is_source {",
     "    if has_expired(now, expiration) {\n        is_destination\n    } else if is_source {"),
    # paychan
    ("claim over the channel's amount", PAYCHAN,
     "    if req_balance > chan_amount {\n        return Err(ChannelError::ChannelUnfunded);\n    }\n", ""),
    ("claim that rewinds the balance", PAYCHAN,
     "    if req_balance <= chan_balance {", "    if req_balance == chan_balance {"),
    ("claim of nothing", PAYCHAN, "    if req_balance <= chan_balance {", "    if req_balance < chan_balance {"),
    ("claim pays the whole balance, not the delta", PAYCHAN,
     "    let payout = req_balance - chan_balance;", "    let payout = req_balance;"),
    ("claim that doesn't raise the channel's balance", PAYCHAN,
     "    Ok((req_balance, payout, dst_balance + payout))", "    Ok((chan_balance, payout, dst_balance + payout))"),
    ("claim that doesn't credit the destination", PAYCHAN,
     "    Ok((req_balance, payout, dst_balance + payout))", "    Ok((req_balance, payout, dst_balance))"),
    ("claim without the credit overflow check", PAYCHAN,
     "    if dst_balance > U64_MAX - payout {\n        return Err(ChannelError::ChannelOverflow);\n    }\n", ""),
    ("close without the corruption check", PAYCHAN,
     "    if chan_amount < chan_balance {\n        return Err(ChannelError::ChannelCorrupt);\n    }\n", ""),
    ("close refunds the whole amount", PAYCHAN, "    let refund = chan_amount - chan_balance;", "    let refund = chan_amount;"),
    ("close that doesn't credit the source", PAYCHAN,
     "    Ok((refund, src_balance + refund))", "    Ok((refund, src_balance))"),
    ("claim and close against the old balance", PAYCHAN,
     "match close(chan_amount, new_balance, src_balance) {", "match close(chan_amount, chan_balance, src_balance) {"),
    ("strict expiry at the mark", PAYCHAN,
     "            if strict {\n                now > t", "            if strict {\n                now >= t"),
    ("legacy expiry only after the mark", PAYCHAN,
     "            } else {\n                now >= t", "            } else {\n                now > t"),
    ("the source closes a funded channel at once", PAYCHAN,
     "        chan_balance == chan_amount\n", "        chan_balance <= chan_amount\n"),
    ("a close request extends the expiration", PAYCHAN,
     "            if e > settle {\n                settle", "            if e < settle {\n                settle"),
    ("settle expiration wraps", PAYCHAN,
     "if settle_delay > U32_MAX - now { U32_MAX } else { now + settle_delay }",
     "if settle_delay > U32_MAX - now { now } else { now + settle_delay }"),
    # sponsor
    ("begin without budget", SPONSOR, "    if remaining == 0 || owner_count == U32_MAX", "    if owner_count == U32_MAX"),
    ("begin without the overflow guard", SPONSOR, " || sponsoring == U32_MAX {", " {"),
    ("begin that doesn't count for the sponsor", SPONSOR,
     "Some((owner_count + 1, sponsored + 1, sponsoring + 1, remaining - 1))",
     "Some((owner_count + 1, sponsored + 1, sponsoring, remaining - 1))"),
    ("begin that charges the owner", SPONSOR,
     "Some((owner_count + 1, sponsored + 1, sponsoring + 1, remaining - 1))",
     "Some((owner_count + 1, sponsored, sponsoring + 1, remaining - 1))"),
    ("begin that doesn't spend budget", SPONSOR,
     "Some((owner_count + 1, sponsored + 1, sponsoring + 1, remaining - 1))",
     "Some((owner_count + 1, sponsored + 1, sponsoring + 1, remaining))"),
    ("end with nothing sponsored", SPONSOR,
     "    if owner_count == 0 || sponsored == 0 || sponsoring == 0 {\n        None\n    } else {\n        Some((owner_count - 1,",
     "    if owner_count == 0 || sponsoring == 0 {\n        None\n    } else {\n        Some((owner_count - 1,"),
    ("end that keeps the sponsor's count", SPONSOR,
     "Some((owner_count - 1, sponsored - 1, sponsoring - 1, remaining))",
     "Some((owner_count - 1, sponsored - 1, sponsoring, remaining))"),
    ("end that keeps the owner's sponsored count", SPONSOR,
     "Some((owner_count - 1, sponsored - 1, sponsoring - 1, remaining))",
     "Some((owner_count - 1, sponsored, sponsoring - 1, remaining))"),
    ("end that restores budget", SPONSOR,
     "Some((owner_count - 1, sponsored - 1, sponsoring - 1, remaining))",
     "Some((owner_count - 1, sponsored - 1, sponsoring - 1, remaining / 2))"),
    ("revoke that also drops the object", SPONSOR,
     "Some((owner_count, sponsored - 1, sponsoring - 1, remaining))",
     "Some((owner_count / 2, sponsored - 1, sponsoring - 1, remaining))"),
    ("revoke that leaves the sponsor paying", SPONSOR,
     "Some((owner_count, sponsored - 1, sponsoring - 1, remaining))",
     "Some((owner_count, sponsored - 1, sponsoring, remaining))"),
    ("revoke from a broken state", SPONSOR, " || sponsored > owner_count {", " {"),
    ("begin then end skips the end", SPONSOR,
     "        Some((o, sd, sg, rem)) => end_sponsor(o, sd, sg, rem),", "        Some((o, sd, sg, rem)) => Some((o, sd, sg, rem)),"),
    # the definitions and a theorem, to show that proofs/ is checked too
    ("spec: total_reserved forgets the sponsor", SPECS,
     "= owner_reserved owner_count sponsored + sponsoring", "= owner_reserved owner_count sponsored"),
    ("spec: expiry is strict", SPECS, "= leb expiration now", "= ltb expiration now"),
    ("theorem: revoke conserves without the invariant", THEOREMS,
     "  (o sd sg : ℕ) → 0 < sd → 0 < sg → sd ≤ o →\n  (total_reserved o (sd - 1)",
     "  (o sd sg : ℕ) → 0 < sd → 0 < sg → sd ≤ o + 1 →\n  (total_reserved o (sd - 1)"),
]


def refused(cwd):
    run = subprocess.run(BAZEL + ["run", "//:xrpl_checks.dev"], cwd=cwd, capture_output=True, text=True)
    out = run.stdout + run.stderr
    if run.returncode == 0 and "passes its trial" in out:
        return False, ""
    if run.returncode == 0:
        sys.exit("inconclusive zero exit without 'passes its trial':\n" + out[-3000:])
    errors = [
        line for line in out.splitlines()
        if line.startswith("error") or "did not pass" in line or "unproved" in line or "failed to prove" in line
    ]
    if not errors:
        sys.exit("the check itself failed (non-prover error):\n" + out[-3000:])
    return True, errors[0]


def main():
    root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="xrpl-checks-mutants-") as tmp:
        work = Path(tmp)
        crate = work / "crate"
        crate.mkdir()
        for item in (".bazelrc", ".bazelversion", "BUILD.bazel", "MODULE.bazel", "src", "specs", "proofs"):
            src_item = root / item
            dst_item = crate / item
            if src_item.is_dir():
                shutil.copytree(src_item, dst_item)
            else:
                shutil.copy2(src_item, dst_item)
        rattle_sibling = root.parent / "rattle"
        if rattle_sibling.is_dir():
            (work / "rattle").symlink_to(rattle_sibling)

        # Require a passing unmodified baseline before testing any mutant.
        baseline = subprocess.run(BAZEL + ["run", "//:xrpl_checks.dev"], cwd=crate, capture_output=True, text=True)
        if baseline.returncode != 0 or "passes its trial" not in (baseline.stdout + baseline.stderr):
            sys.exit("unmodified baseline failed:\n" + (baseline.stdout + baseline.stderr)[-3000:])

        survivors = 0
        for name, rel_path, old, new in MUTANTS:
            target = crate / rel_path
            original = target.read_text(encoding="utf-8")
            if original.count(old) != 1:
                sys.exit(f"{name}: the text to replace occurs {original.count(old)} times in {rel_path}")
            try:
                target.write_text(original.replace(old, new), encoding="utf-8")
                caught, why = refused(crate)
            finally:
                target.write_text(original, encoding="utf-8")
            if caught:
                print(f"REFUSED   {name}: {why[:150]}", flush=True)
            else:
                survivors += 1
                print(f"SURVIVED  {name}", flush=True)
        print(f"{len(MUTANTS) - survivors} of {len(MUTANTS)} mutants refused")
        sys.exit(1 if survivors else 0)


main()

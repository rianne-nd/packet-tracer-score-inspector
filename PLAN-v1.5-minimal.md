# PLAN v1.5.0 - "normal + minimal" modes for pka-score-inspector

Author: lead session, Dec 10, 2026. Status: DRAFT for review.

## Background (why)
- v1.4.0 added graded-scope awareness (checkType on COMPARISONS head nodes:
  "1" = scored by Check Results, "0" = reference-only). Proven live Dec 10:
  FINALS-IT2626L.2026.pka grades ONLY BR1 (1,057 pts) + HQ (1,376 pts);
  the other 15,626 pts of tree are reference-only. A two-device paste scored 100%.
- Edrianne wants the tool split into two experiences:
  1. NORMAL mode  = the original engine, clean. No graded/reference commentary
     anywhere in the default output (she finds it cluttered).
  2. MINIMAL mode = a new mode that emits only what is actually needed:
     graded devices only, and inside each block only the lines that truly
     need typing (skip lines already correct in the start config).

## Mode inventory after v1.5
  1 score / 2 commands / 3 all (normal, original, clean) / 4 locks /
  5 guide / 6 graded scope (v1.4, unchanged) / 7 MINIMAL (new) / Q quit
  CLI: --mode {score,commands,all,locks,guide,graded,minimal}

## Change 1 - normal mode cleanup (restore original card)
- print_file_card(): REMOVE the "Graded:" and "Ref-only:" lines added in
  v1.4.0. The card returns to the exact pre-v1.4 output.
- Nothing else in modes 1-5 changes. GRADED_SCOPE.txt (mode 6) stays as the
  place where scope info lives.
- Note: loaded.grading stays computed (mode 6 and 7 need it); it is just no
  longer printed in the card.

## Change 2 - new build_minimal_commands(start_lines, answer_lines, model)
Goal: same safety as build_commands(), but emit only changed lines.

Reuse parse_config() (ordered (global,cmd) / (section,header,subs) entries)
and negate()/RE_ENABLE exactly as build_commands does, with these diffs:

  1. Global adds: answer global not in start globals -> emit (same as now).
  2. Global removals: same RE_ENABLE/negate logic as now (conservative;
     negate() returns None for unsafe lines, e.g. "no ip address").
  3. Section exists in both, subs differ:
       added   = answer subs whose normalized text is NOT in start subs
                 (answer order, deduped by normalized text)
       removed = start subs not in answer subs WHERE negate(sub) is not None
                 (conservative - e.g. "clock rate 2000000" removal is skipped
                 because negate() has no safe form for it, which also matches
                 the FINALS scoring quirk where ISP startup expects clock rate)
       emit header + removed-negations + added + exit  (only if any)
  4. Section NEW in answer (not in start):
       emit header + all subs + exit, PLUS the no-shutdown heuristic:
         if header starts with "interface "
         AND model is a ROUTER (model prefix in 1941/1841/2801/2811/2901/2911)
             OR header starts with "interface Tunnel"
         AND subs contain "ip address " or "ip address dhcp" or "tunnel source "
         AND subs do NOT contain "shutdown"
         AND subs do NOT already contain "no shutdown"
       then append " no shutdown" as the last sub.
       Rationale: IOS router ports and tunnels default to admin-down; a new
       interface with an IP will never come up without it. Switch models are
       excluded (PT switch ports/SVIs default up). This closes the known
       DRaas gap (blank router needed no shut on Tunnel0/G0/0/S0/0/1).
  5. Filters for lines that must never be typed:
       - "license udi ..." (PT writes it automatically per device; typing it
         is redundant) - drop and remember that it was dropped for a footnote.
       - "version ..." / "Building..." / "Current..." already dropped by
         parse_config noise handling.
  6. Wrap only if body non-empty: enable / configure terminal / body / end /
     write memory.
  7. Blank-start devices (no RUNNINGCONFIG in start snapshot, like DRaas):
     start_lines = [] -> every answer global is "new" and every section is
     "new", so the output is the full answer block + heuristics. This is
     intentional: we do NOT try to model PT default configs (risk of losing
     points), and the extra idempotent lines are harmless.

## Change 3 - build_minimal_report(loaded) -> MINIMAL.txt
Layout:
    ======================================================================
    MINIMAL MODE - graded devices only, least typing possible
    ======================================================================

      Graded scope: 2,433 pts - BR1, HQ
      (full breakdown: GRADED_SCOPE.txt, menu 6)

    ======================================================================
    # BR1  (1941)
    ======================================================================
    <minimal block>

    ======================================================================
    # HQ  (1941)
    ======================================================================
    <minimal block>

    Already correct, nothing to paste: <graded devices with no diff>
    (none graded beyond the blocks above, if empty line is omitted)

    Not graded (skip unless a live demo needs them): DRaas, ISP

    Finish: wait 40-60s for links/OSPF -> Check Results -> save the .pka once.

  - Skip devices entirely whose minimal body is empty (they are listed in
    the "Already correct" line instead).
  - Ungraded-but-differs footer: one line, names only (from per_device keys
    not in graded). No line counts, no lecture - keep it minimal.
  - If the file has no grading tree: say so and fall back to listing all
    device blocks (graded == everything).

## Change 4 - plumbing
  - run(): mode "minimal" writes MINIMAL.txt; has_configs guard extended;
    effective_mode chain gains "minimal" (and keeps the v1.4 is_file fixes).
  - main(): --mode choices += "minimal".
  - ask_mode(): option 7 + parse + error line "1..7 or Q".
  - APP_VERSION -> 1.5.0; module docstring --mode line updated;
    README.md: menu sample gains 7, file list gains MINIMAL.txt, short
    "Minimal mode (v1.5)" section next to the Graded scope section.
  - Commit locally ONLY (standing rule: never push without her OK).

## QA plan
  1. py_compile.
  2. Regression: --mode all on FINALS + LongTest4 + LongTest3 into _qa/post;
    compare vs v1.4.0 baselines with version-stamp + timestamp lines
    normalized. Expected: zero real diffs (card change is console-only).
  3. Correctness spot-check: --mode minimal on FINALS -
       BR1 block must be exactly: hostname BR1 / ip cef / ip ftp x2 /
       G0/0(no shut, ip) / ospf network 192.168.0.192 / ntp 192.168.0.225
       (no duplex/speed, no network .224 - those are already correct)
       HQ block must contain tunnel(+mtu+no shut), nat/acl/route, line con
       password, ntp 8.8.8.100, ftp creds - and must NOT re-emit duplex/
       speed/log-adjacency/ip classless/flow-export/username.
       DRaas must NOT appear in blocks (ungraded) but MUST appear in the
       not-graded footer; BR2/switches/PCs/servers must not appear anywhere.
  4. --mode minimal on LongTest4 + LongTest3 (different topologies): no
     crash, blocks plausible, unchanged devices listed.
  5. Menu render check (ask_mode listing includes 7).

## Known risks / open questions for reviewers
  R1. Leaf-level checkType (0/2 mix inside graded branches) semantics are
      unverified; minimal mode trusts the SECTION flag only. Acceptable?
  R2. negate()-based removals can miss odd cases (e.g. a removed "ip nat"
      statement is negated fine, but a changed "switchport mode" line has
      no safe negate and is silently skipped). Full mode remains the safe
      reference; minimal is a speed-run aid. Acceptable tradeoff?
  R3. The no-shutdown heuristic could add "no shutdown" to a NEW interface
      the instructor intended to stay down but forgot "shutdown" in the
      answer. Rare; the full-mode diff would show the same absence. OK?
  R4. For blank-start devices we emit the full block (including lines PT
      defaults already have, like "no service timestamps ..."). Less typing
      would require modeling PT defaults - rejected as risky. OK?
  R5. Menu is growing (7 options). Merge mode 6 into 7? (Proposal: keep 6 -
      it is the audit view; 7 is the speed-run view.)

## Out of scope
  - Any change to scoring files, locks report, or guide structure.
  - Leaf-level checkType filtering (pending future empirical proof).
  - Pushing to any remote.

## REVIEW OUTCOME (Dec 10, 2026 - three reviewer agents)

Reviewed by plan-critic, diff-bugs (simulated the algorithm on all 8 local
pkas + 23 synthetic tests), and integration-bugs (live decode probes).
All verdicts: implement with fixes. Folded in:

- MINIMAL.txt gained the "Graded but no CLI block" line (LongTest4 has 14
  graded branches - PCs/test items - with no device block).
- effective_mode has an explicit has_minimal arm; the has_configs guard
  tuple gained "minimal"; the report README lists GRADED_SCOPE.txt and
  MINIMAL.txt by file existence (fixes a v1.4 gap).
- No-shutdown heuristic uses not _looks_like_switch(model) instead of a
  fixed model list; trigger also matches ipv6 address / tunnel source;
  conditions fully parenthesized.
- Global removals emitted before adds; edited numbered ACLs rebuild
  wholesale (no access-list N + all answer ACEs); edited named ACLs
  rebuild wholesale too.
- Start-only sections: safe negations when non-overlapping, "! note:"
  comment when overlapping (the line-vty case); such devices are never
  classified "Already correct".
- Whitespace-collapsed normalization; negation==add deduped;
  absolute-replacement families (switchport/description/duplex/speed/mtu)
  skip redundant "no" forms.
- license udi: silent drop (PT auto-writes it), rationale lives in README.
- No-grading-tree fallback: graded = set(per_device), explicit header line.
- QA (all green): stamp-normalized regression vs v1.4.0 baselines shows
  zero real diffs; FINALS minimal assertions pass (BR1 exact delta, HQ
  tunnel/nat/acl, footer DRaas+ISP); byte-identical repeat runs; menu,
  card, mixed-run and CRLF checks; no-tree fallback exercised via stub.
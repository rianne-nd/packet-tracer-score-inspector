# PLAN v1.6.0 - "awareness": make the tool understand what Packet Tracer actually grades

Status: DRAFT for Edrianne's go-ahead. Written Dec 11, 2026 from a 5-agent
research round (plan critique, algorithm bug-hunt, integration review,
coverage audit, public-format research) plus lead verification.

## 1. GROUND TRUTH (what Check Results actually scores)

checkType is an official Packet Tracer enum on every NAME node
(PT Extensions API class Tree_Node: eCheckTypeBlank=0, eCheckTypeHalf=1,
eCheckTypeFull=2; gray-checkbox = "only some features in the category are
assessed"):

  0 = Blank  - not assessed (reference text / unchecked authoring item)
  1 = Half   - container with a mix of assessed and unassessed children
  2 = Full   - a graded leaf item

Therefore: THE GRADED SET IS EXACTLY THE LEAVES WITH checkType="2".
Branch heads (1) are containers, not score. Verified three ways:
official enum + PT 9.0.1 reverse-engineering guide + leaf census on all
local files, and consistent with every live 100% run.

Per-file graded sets (ct=2 leaves):
  FINALS-IT2626L.2026 : 166 pts / 34 items  (BR1 60 + HQ 106)
  LongTest4.2026.3ITE : 318 pts / 222 items (303 config + 15 connectivity)
  LongTest3-Updated   : 102 pts /  67 items
  Puno_LT2 / lwolow   : 153 pts / 131 items each

The 34 FINALS graded items map one-to-one to the teacher's pointers
(SSH prep via ftp creds, GRE Tunnel0 lines, OSPF networks +
default-information originate, ACL 12, NAT route, ntp server): the two
blocks Edrianne pasted covered precisely these - hence 100%.

Also verified this round: INITIALSETUP is a parallel never-graded tree
(all ct=0) - must never be summed; ConnectivityTests are graded from
answer-network SCENARIO PDUs with TEST_CONDITION (Do Not Test /
Successful / Fail), mirrored as ct=2 leaves (LT4: 5 x 3p); two
alternative grading engines exist (Scoring Model JS scripts, Variable
Manager pools) but are EMPTY stubs in all local files - any external
pka using them cannot be scored from COMPARISONS alone.

## 2. BACKLOG

### P0 - correctness (build first)

  P0-1  Gate the graded set on leaf checkType=="2".
        - grading_scope(): count points/checks from ct=2 leaves only;
          keep branch names as grouping.
        - GRADED_SCOPE.txt / MINIMAL.txt scope lines show the true total
          (FINALS: 166 pts / 34 items, not 2,433).
        - scoring_all.txt / scoring_key.txt: mark every line [graded] or
          [reference]; "Total graded points" becomes the ct=2 sum and a
          separate "all-branch total" line keeps the raw number.
        - Affects modes 1/2/3 too (fixes the still-shipping 18,059 label).

  P0-2  Emit "crypto key generate rsa" when the answer flips
        ENGINE/SECURITY ENABLED 0->1 (MODULUS_BITS 0->1024).
        - Place it after the hostname line (key name derives from it).
        - Grading reads ENGINE/SECURITY, which no config paste sets;
          LT4/SANTOS HQ-Admin is CLI-locked + SSH-only, so without the
          key a perfect paste still fails. Add a one-line note when the
          device is CLI-locked ("SSH needs this key").

  P0-3  Endpoint settings fixes in collect_endpoint_settings:
        - Default Gateway must come from ENGINE > GATEWAY (PT 9.0.1
          grades strictly from there; PORT_GATEWAY is ignored by the
          grader - documented + verified in the PT901 format guide).
        - Add the DNS client field (ENGINE > DNS_CLIENT > SERVER_IP) to
          ENDPOINTS.txt ("DNS Server IP", 1p per PC/server in LT4).

### P1 - coverage features

  P1-1  Engine-diff "Server / GUI checklist" report section
        (new file: GUI_CHECKLIST.txt, part of guide + all modes):
        generic start-vs-answer ENGINE diff per device, covering
        DHCP_SERVERS pools (LT4/SANTOS: ~100 pts across 5 servers),
        LICENSE_MANAGER (activation + EULA-accept warning after any
        "license boot" line), SECURITY (keys - feeds P0-2), DNS_CLIENT,
        CONFIG_REGISTER (0x2142->0x2102 note; 1p; empirically tolerated),
        CUSTOM_VARS. Each row: device, field, start value, answer value,
        where to fix it in PT (Config tab / Desktop app / Services tab).

  P1-2  Connectivity tests done properly:
        - collect_pdus: tag each PDU with its source block (student /
          initial / answer) and read TEST_CONDITION + POINTS.
        - Surface graded ConnectivityTests leaves in GRADED_SCOPE /
          MINIMAL footer ("ping tests: X pts - verified by Check Results,
          not by pasting").

  P1-3  XML robustness: sanitize raw control bytes inside <LINE> text
        (banner motd ^C = 0x03) before ElementTree parsing - ~half of
        modern PT files in the wild are non-well-formed; all 8 local
        files are clean, but foreign files crash today. Sanitize + warn.

  P1-4  Startup drift note (informational only): when answer-STARTUP
        differs from answer-RUNNING on a graded device, print one line
        ("answer startup has N lines the running config does not -
        tolerated by Check Results; keep write memory"). Empirically
        drift cost zero points on every live run; write memory is the
        only requirement (without it: 82-515 pts at risk per file).

### P2 - defensive / research

  P2-1  Alternative-engine detection: warn loudly when
        SCRIPT_MODULE/SCRIPTS has non-empty CONTENT ("scored by Scoring
        Model scripts - tree totals unreliable") or VARIABLE_MANAGER has
        any pool ("randomized activity - values may vary per student").
        All local files: empty stubs.
  P2-2  Report FORWARD_ANS_SIM_MS (0 locally) and UNLOCK_ASSESSMENT_ITEM_
        PERCENT (100 locally) in locks_and_log.txt when non-default.
  P2-3  Surface overrideDBGrading / obfuscateName occurrences in the
        locks report (informational; overrideDBGrading = "grade from
        answer network even if locked" per the PT 9.0.1 format guide).

## 3. IMPLEMENTATION SKETCH (pka_score.py)

  - grading_scope(root): walk leaves; graded = leaf NAME checkType=="2";
    group by top branch for display; keep REFERENCE = everything else.
  - write_scoring_files / print_scoring: accept the graded set; prefix
    lines and recompute totals (P0-1).
  - New collect_engine_diff(root, start_idx, answer_idx): walks
    ENGINE children (SECURITY, DHCP_SERVERS, DNS_CLIENT,
    LICENSE_MANAGER, CONFIG_REGISTER, CUSTOM_VARS) for the start and
    answer blocks, returns per-device field changes (P1-1, P0-2 input).
  - build_commands / build_minimal_commands: insert crypto key line
    after hostname when engine diff says so (P0-2); blocks already end
    with write memory.
  - collect_endpoint_settings: GATEWAY + DNS_CLIENT (P0-3).
  - collect_pdus: block attribution + TEST_CONDITION (P1-2).
  - parse_xml: pre-sanitize control bytes < 0x09,0x0a,0x0d etc. in LINE
    text; set a flag surfaced as a warning (P1-3).
  - Version 1.6.0; README + PLAN review-outcome; local commit only.

## 4. QA PLAN

  - Stamp-normalized regression on all 8 pkas (modes all/graded/minimal):
    the ONLY expected content changes are the corrected scope numbers and
    the new [graded]/[reference] markers.
  - FINALS: graded total must print 166 pts / 34 items; MINIMAL blocks
    unchanged (they already cover exactly the 34 items); BR1/HQ blocks
    gain "crypto key generate rsa" ONLY if the engine diff says so
    (FINALS answer keys exist in start - verify before emitting).
  - LT4/SANTOS: crypto key line must appear for HQ-Admin; GUI_CHECKLIST
    must list the 5 DHCP-pool changes; connectivity leaves 15 pts shown.
  - Puno_LT2/lwolow: graded totals 153 pts; no false warnings (stubbed
    engines must stay silent).
  - Repeat-run byte-identity; menu render; mixed-run README.

## 5. RESEARCH APPENDIX (sources)

  - PT Extensions API Tree_Node (checkType enum, ComparatorClass/eclass,
    getCheckOnlyTree): tutorials.ptnetacad.net/help/default/IpcAPI/class_tree_node.html
  - PT Activity Wizard - Answer Network (assessment items, connectivity
    tests, dynamic feedback, points/feedback):
    tutorials.ptnetacad.net/help/default/activityWizard_answerNetwork.htm
  - PT Activity Wizard - Assessment Items / Variable Manager / Scoring
    Model and Scripting: activityWizard_assessmentItems.htm,
    activityWizard_variableManager.htm, activityWizard_scoringModelAndScripting.htm
  - PT 9.0.1 .pkt format reverse-engineering (ACTIVITY.md,
    FORMAT_SPECIFICATION.md, PT901_COMPATIBILITY.md):
    github.com/aacanadaa/packet-tracer-pkt-format
  - Decoders: github.com/jeamxn/cisco-pka-to-xml, github.com/mircodz/pka2xml,
    github.com/axcheron/ptexplorer (legacy PT5)
  - Third-party graders: PTAGrader, CiscoPacketTracer-AIgrader, CSSS
  - Local evidence: leaf census script output (this round), coverage
    matrix (_qa/coverage-auditor/, kept), startup drift artifacts
    (_qa/startup-auditor/, kept).

## 6. IMPLEMENTATION OUTCOME (Dec 12, 2026 - v1.6.0 shipped)

All P0 + P1 + P2 items implemented. Two findings adjusted the plan:

- The crypto-key flip exists in the LOCAL files only as a start-snapshot
  choice: LT4.backup/SANTOS.before flip at block 0; the taken LT4/SANTOS
  flip because pick_snapshots chose a key-less start (#2). LT3/Puno/lwolow
  and FINALS have no flip - FINALS blocks stay unchanged.
- is_key_check's SKIP_PATH used to exclude ALL LINES checks; with the
  graded-only key file that excluded the actual exam (all 34 FINALS
  graded items are LINES). Key rule now: graded items are always
  key-worthy; SKIP_PATH only de-noises ungraded lines.

QA: scope sums verified on all 8 pkas (166/318/318/102/318/318/153/153),
FINALS key file = exactly the 34 graded items, crypto lines only in the
4 LT4-family files and only in the HQ-Admin block, graded connectivity
tests (condition=3) surfaced, GUI_CHECKLIST exam-true on FINALS
("nothing graded" + 27 skipped), changes.txt byte-identical canary,
repeat-run byte-identity, compile clean, stamp-normalized regression
confined to expected files.
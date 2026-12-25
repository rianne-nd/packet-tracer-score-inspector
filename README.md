# PKA Score Inspector

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

Drag a Cisco Packet Tracer activity (`.pka` / `.pkt`) onto the launcher and get:

- every graded check, its point value, and the expected answer
- the exact IOS commands that earn those points, per device
- PC / server IP, mask, and gateway settings
- the Simple PDU connectivity tests that award points
- a diff of what the answer config adds or removes
- which devices the activity locks (CLI / Config / Services tabs)
- the CLI command log stored inside the activity file

Everything is generated locally by deterministic Python. **No AI or LLM is used at runtime**, nothing is uploaded, and the activity file is never modified.

---

## Quick start

1. Download or clone this repository.
2. Double-click **`PKA-Score.cmd`**.
3. Pick your `.pka` or `.pkt` file in the window that opens.
4. The tool reads the activity and shows a summary, then asks what you want:

```text
  ----------------------------------------------------------------------------
  ACTIVITY LOADED
  ----------------------------------------------------------------------------
  File       LongTest3-Updated.pka  (409.1 KB)
  PT build   8.2.2.0400
  Grading    11,474 points across 11,387 checks
  Devices    6 need work, 2 already match

  ----------------------------------------------------------------------------
  WHAT DO YOU WANT TO SEE?
  ----------------------------------------------------------------------------

   1  Scoring criteria
      Every graded check, its point value, and the expected answer.

   2  Config commands
      IOS commands per device, with an explanation for each line.

   3  Everything  (recommended)
      Scoring criteria first, then the config commands.

   4  Locks & command log
      Which devices are locked, and the CLI log saved in the file.

   5  Step-by-step guide
      How to reach each device, the IPs, and the commands.

   6  Graded scope only
      Paste blocks for only what Check Results scores, plus a warning
      list of devices that differ but are not graded.

   7  Minimal (graded only, least typing)
      Same graded devices, but each block carries only the lines that
      truly change the config - skips lines already correct.

   8  Score walk (expected % per step)
      Annotates the blocks with the Check Results percent each step
      should add - follow along and anticipate the score.

   Q  Quit

  Choice [3]:
```

The window stays open after the report is printed, so you can read everything
and copy the commands. After a report, press **Enter** to quit or pick another
view of the same file.

You can also drag the activity file directly onto `PKA-Score.cmd` in Explorer;
it skips the picker and goes straight to the summary and menu.

---

## Requirements

| Requirement | Notes |
| --- | --- |
| Windows x64 | The vendored `libtwofish.dll` is a Windows x64 build. |
| Python 3.8+ | Install from [python.org](https://www.python.org/downloads/) and tick **Add python.exe to PATH**. |
| No pip packages | The tool uses only the Python standard library. |

Linux and macOS are possible with the upstream decoder, but this repository only ships the Windows DLL. See [jeamxn/cisco-pka-to-xml](https://github.com/jeamxn/cisco-pka-to-xml) if you want to build `libtwofish.so` / `libtwofish.dylib` yourself.

---

## What it writes

All output goes into one folder next to the activity, so nothing is scattered around:

```text
<activity>_report/
├── README.txt                      what the report contains
├── changes.txt                     answer-vs-start config diff
├── locks_and_log.txt               per-device tab locks + the stored command log
├── GRADED_SCOPE.txt                what Check Results scores + blocks for those devices only
├── MINIMAL.txt                     graded devices only - least-typing paste blocks
├── SCORE_WALK.txt                  expected Check Results % after every step
├── GUI_CHECKLIST.txt               engine-level settings the graded checks need
├── GUIDE.txt                       step-by-step guide (access, IPs, commands)
├── scoring/
│   ├── scoring_all.txt             every graded check (can be large)
│   └── scoring_key.txt             the checks that matter most
└── commands/
    ├── ALL_COMMANDS.txt            every device block in one paste-ready file
    ├── ALL_COMMANDS_EXPLAINED.txt  the same commands with a note above each one
    ├── <Device>.txt                one paste-ready block per device
    └── ENDPOINTS.txt               PC/server settings + graded PDU tests
```

Running the tool again only rewrites the section you chose, so you can view
the scoring criteria, return to the menu, and add the config commands without
losing the first report.

---

## Graded scope (v1.4)

The Activity Wizard keeps every item in the file's grading tree even when
the instructor does not include it in the live score. Verified Dec 10, 2026:
a branch whose head node carries `checkType="1"` is scored; `checkType="0"`
branches are reference-only. When a file mixes both, the summary shows the
real graded total, and mode **6** (`--mode graded`) writes
`GRADED_SCOPE.txt`: the graded branches, paste blocks for only those
devices, and a warning list of ungraded devices whose start config still
differs from the answer (configure those only if a live demo - ping, FTP,
browsing - must pass through them).

---

## Minimal mode (v1.5)

Choose **7** (or `--mode minimal`) and the tool writes **MINIMAL.txt**:
paste blocks for the graded devices only, where each block carries just
the lines that actually change the starting config (a line already
correct in the start file is never re-typed). Two extras keep it safe:

- new router interfaces and tunnels in the answer get a `no shutdown`
  line (router ports and tunnels default to admin-down - the gap that
  bit a blank Disaster-Recovery router), and
- `license udi ...` lines are dropped: Packet Tracer writes that line
  into every router by itself.

If the remaining differences have no safe typeable form, the device is
listed with a note instead of a wrong block. This is the fastest mode on
exam day; mode 6 is the audit view, mode 2/3 the full reference.

---

## Score walk (v1.7)

Choose **8** (or `--mode scorewalk`) and the tool writes **SCORE_WALK.txt**:
the paste blocks annotated with the **expected Check Results percent after
every step**. Each ticked line shows `+Np -> approx X%` - the points that
step adds and the running total, computed from the file's true graded set
(checkType=2 leaves). GUI steps (Desktop > IP Configuration) and a cabling
step appear when the activity grades them; `write memory` shows the jump
it unlocks from the startup-configuration checks. A footer lists anything
the walk cannot attribute to a typing step (live protocol state,
connectivity tests). Use it to confirm you are following the blocks
correctly without running Check Results after every line.

---

## Graded awareness (v1.6)

Packet Tracer marks every grading item with an official flag (`checkType`:
0 = Blank/not graded, 1 = Half/container, 2 = Full/graded). The tool now
gates ALL totals on the `checkType=2` leaves, so "graded points" is what
Check Results really scores; every other line is labelled `[ref]` in the
scoring report, and `scoring_key.txt` lists graded items only. Two more
graded channels are read straight from the device engine, which no config
paste can set:

- **SSH keys** (`ENGINE/SECURITY`): when the answer has a key the start
  lacks, the paste blocks end with `crypto key generate rsa` + `1024`,
  and `GUI_CHECKLIST.txt` explains why.
- **Connectivity tests**: answer-network PDUs carry a `TEST_CONDITION`
  (0 = do not test); the graded ones are listed with their points in
  `ENDPOINTS.txt` and are run by Check Results itself.

Endpoints now read the PT 9 grading sources (Default Gateway from
`ENGINE>GATEWAY`, plus the DNS client field). Malformed files (raw control
characters inside banner text) are sanitized with a console warning, and
activities graded by the Scoring Model engine or randomized through the
Variable Manager produce a loud warning instead of wrong totals.

---

## How it works

1. **Decrypt** the activity with Twofish-EAX and zlib, using the same format
   Packet Tracer has used since PT 7.x. The decoder is vendored from
   [`jeamxn/cisco-pka-to-xml`](https://github.com/jeamxn/cisco-pka-to-xml).
2. **Read the grading tree** from the activity's `<COMPARISONS>` section. Every
   leaf node is one check with a point value and an expected value.
3. **Find the start and answer snapshots.** Activities store several
   running-config snapshots, and the order is not guaranteed. The tool scores
   each snapshot against the expected values in the grading tree: the snapshot
   with the fewest matches is the start, the one with the most matches is the
   answer. Ties go to the earliest snapshot for the start and the most
   complete one for the answer.
4. **Diff the configs** with a small IOS config parser and `difflib`. Only the
   lines the answer adds or changes are emitted, grouped under the correct
   interface / router block.
5. **Write the reports** and print the same information to the console.

There is no model, API key, prompt, or network call anywhere in the tool.
`difflib` and the config parser produce the commands.

---

## Locks and the command log

Choose **4** (or `--mode locks`) and the tool also reads two more things
the activity stores:

- **The activity's locking tree.** The instructor's Activity Wizard writes
  a tree of every item that can be locked. A `Use ... Tab` entry set to
  locked means Packet Tracer refuses that tab on that device - that is the
  "device is locked" popup. The report lists every device and its locked
  tabs, so you know whether a device must be configured through the CLI,
  SSH, or a console connection before you start typing.
- **The stored command log.** Packet Tracer keeps every CLI command typed
  in the session (date, device, prompt, exact text) in a `COMMAND_LOGS`
  section, and that section is written into the saved .pka. The report
  counts the entries and groups them by device and time. Cisco's help
  says the command log is session-only, but files saved by Packet
  Tracer 9 demonstrably carry it, so treat it as part of the file you
  hand in.

  If the copy of the activity has the locking tree disabled (a pristine,
  untaken file), the report says so - those locks were authored but are
  not active.

---

## The step-by-step guide

Choose **5** (or `--mode guide`) and the tool writes **GUIDE.txt**, a
complete walkthrough generated from the activity file alone - no AI,
no internet:

- **STEP 1** how to reach each device: which CLIs are open, and for
  locked ones, how to connect a console cable and which passwords to
  type (read from the starting configs; hashed enable secrets are
  marked as such). Console cables that are already attached are named,
  so you can use the PC side directly.
- **STEP 2** every PC/server IP, mask, and gateway for the IP
  Configuration window.
- **STEP 3** the DNS/NTP/TFTP services the answer network expects.
- **STEP 4** the paste-ready command blocks, open-CLI devices first,
  locked ones after.
- **STEP 5** save commands, the graded Simple PDUs, and Check Results.
- **APPENDIX** the activity's own instruction pages, extracted from
  the file.

Passwords: the LOGIN lines come from the starting configs, and
`enable secret` hashes are looked up in `known_passwords.json` -
each entry there was verified against the activity's own hash, so
the guide can print the real password in plain text. Add your own
`hash: password` pairs to that file for other activities.

This file is rebuilt from scratch on every run, so it stays correct
even if the activity changes.

---

## Command-line use

```bat
python pka_score.py activity.pka
python pka_score.py activity.pka --mode score
python pka_score.py activity.pka --mode commands --no-pause
python pka_score.py activity.pka --mode locks --no-pause
python pka_score.py activity.pka --mode guide --no-pause
python pka_score.py activity.pka --mode graded --no-pause
python pka_score.py activity.pka --mode minimal --no-pause
python pka_score.py activity.pka --mode all --outdir C:\reports
```

| Option | Meaning |
| --- | --- |
| `--mode score` | Only the scoring criteria. |
| `--mode commands` | Only the config commands + endpoints. |
| `--mode graded` | Only the branches Check Results scores (v1.4). |
| `--mode minimal` | Graded devices, least-typing blocks (v1.5). |
| `--mode scorewalk` | Blocks annotated with expected % per step (v1.7). |
| `--mode all` | Both scoring and commands. |
| `--outdir DIR` | Put `<activity>_report` somewhere other than next to the file. |
| `--no-pause` | Skip the final Enter prompt (the menu still appears). |
| `--quiet` | Write the files without console output. |

If `--mode` is omitted, the interactive menu is shown. `--no-pause` only skips
the final Enter prompt; it does not skip the menu. With `--quiet` and no mode,
the tool writes everything without asking.

---

## Reading the scoring report

Each line looks like this:

```text
 2p [IP       ] Ports / Serial0/0/0 / IP Address   ->  10.10.10.5
```

- `2p` — the check is worth 2 points
- `[IP]` — grading category (`Physical`, `IP`, `Switching`, `Routing`, `ACL`, `NAT`, `Other`)
- `Ports / Serial0/0/0 / IP Address` — where the check lives
- `-> 10.10.10.5` — the expected value (the answer key)

Packet Tracer adds the points you earn and converts the total to a percentage,
so a 5-point check matters more than a 1-point check.

---

## Limitations

- The commands reproduce the **answer config stored in the activity**. If the
  instructor left an unusual value in the answer key (for example a default
  gateway that points at the device itself), the tool will reproduce it,
  because that is what Packet Tracer grades. Read the block before pasting.
- The tool targets config-line checks. Activities that also grade live
  protocol state (neighbor adjacency, convergence, STP elections) may need
  extra verification after the config is applied.
- Interface names and port numbers come from the file, so they match the
  topology, but always skim each block before pasting it.
- No `.pka` / `.pkt` files are included in this repository. Bring your own
  activity file.

---

## Privacy

- No network access at runtime.
- No telemetry, accounts, API keys, or cloud services.
- The activity file is opened read-only. The tool never writes to it.
- Generated reports stay on your machine.

---

## Credits

- [jeamxn/cisco-pka-to-xml](https://github.com/jeamxn/cisco-pka-to-xml) — MIT-licensed Packet Tracer decoder, vendored under `vendor/pka2xml/`.
- [mircodz/pka2xml](https://github.com/mircodz/pka2xml) — original documentation of the Packet Tracer file format.
- Niels Ferguson — Twofish reference C implementation.

See `vendor/pka2xml/NOTICE.md` for the third-party notice.

---

## License

MIT. See [LICENSE](LICENSE).

---

## Disclaimer

Use this tool only on activity files you are allowed to inspect. It does not
modify, submit, or unlock anything; it reads the grading data that is already
inside the file and prints it in a readable form.

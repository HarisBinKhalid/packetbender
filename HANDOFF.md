# Handoff: PacketBender

This document exists so another AI agent (or a human) can pick up this project
with zero prior context. Read this first, then the code — it's small enough
to read in full.

## What this is

A desktop GUI (PyQt6 + Scapy) for viewing and editing packets inside PCAP
files, aimed at SIP/RTP telecom debugging but general enough to edit any
packet's L2-L4 fields. Think "Wireshark, but you can actually edit and save."

**This repository is public.** Never commit captures, or put their filenames,
addresses, phone numbers or Call-IDs in code, tests, docs or commit messages.
Real captures are the best way to check a change, as several bugs only showed up
in them, but they stay outside the repository. Tests build their own packets.

## Current state

Version 0.6.0. Published on GitHub (see "Repository and CI" below).

Read `CHANGELOG.md` top to bottom for the full feature/fix history — it's
kept genuinely up to date, not an afterthought. `README.md` covers user-facing
usage. This file covers what those two don't: internal design reasoning,
traps for the next editor, and workflow/process notes.

## Linux and Windows are both supported

**Every change must work on both.** This is a standing requirement from the
user, not a nice-to-have. The app is one codebase with no per-OS branches;
keep it that way where possible. When making a change:

- **Paths**: use `os.path`, never hard-coded separators or locations. Qt
  returns forward slashes on Windows, so normalize what file dialogs and
  drops give you. Windows file names ignore case.
- **Files**: close them promptly. Windows can't overwrite or delete an open
  file. Pass `encoding="utf-8"` for text, as the Windows default differs.
- **Time**: `datetime.fromtimestamp()` raises on Windows for timestamps
  around or before 1970. Use `_format_time()` in `packet_table.py`.
- **Shortcuts and fonts**: `QKeySequence.StandardKey` and system fonts differ
  by OS. Set both explicitly where it matters (see redo, `mono_font()`).
- **Scapy**: don't rely on names from `/etc/services` or on a capture driver
  (Npcap) being installed.
- **Build scripts**: change `build.sh` and `build.ps1` together. They share
  `packetbender.spec`. `build.ps1` must keep CRLF line endings.
- **Icon**: `assets/packetbender.ico` is generated from the logo in `theme.py`.
  Run `python tools/make_icon.py` after changing the logo. The Windows
  executable embeds it. Linux executables can't, so `linux_desktop.py` installs
  a launcher entry and icon; its file name must match the app ID passed to
  `setDesktopFileName()`, or Wayland docks show a generic icon.
- **Docs**: give commands for both when they differ.
- **Verify**: CI runs the tests and builds and launches the executable on
  both. A change isn't done until both pass. If you only tested one OS
  locally, say so.

## Architecture

```
packetbender/
  core/                    # No PyQt imports anywhere in here - all unit-testable headless
    sip_message.py         # SIP parse/serialize (text protocol, treated as HTTP-like headers+body)
    sdp_message.py         # SDP parse/serialize (ordered type=value lines, no semantic modeling)
    rtp_message.py         # Minimal RTP fixed-header dissector (scapy has NO built-in RTP layer)
    xml_message.py         # XML detect/validate/pretty-print (xml.dom.minidom)
    layer_fields.py         # Generic L2-L4 field introspection for ANY scapy packet
    edits.py                 # Diff an edited packet, replay the changes on others
    packet_filter.py          # Filter language (parse, FilterError, suggest)
    header_fields.py           # Every L2-L4 field, for filters and columns
    pcap_model.py             # PcapModel (load/save) + PacketRecord (per-packet state + edits)
    decode.py, rewrite.py      # Reading and editing the main headers without Scapy
    capture_file.py            # pcap and pcapng readers and writers (byte level)
    tcp_stream.py               # TCP renumbering, SIP messages spanning packets
    calls.py                     # Calls and RTP streams, and comparing two versions
    rtp_tools.py, sdp_sync.py    # Edits to a whole RTP stream, G.711, WAV; its SDP
  gui/
    main_window.py            # Files, undo history, filtering, applying edits
    packet_table.py            # Packet list (table model + sort/filter proxy)
    packet_editor.py            # Editor panel; loads and writes back one record
    columns.py                   # Columns, and the dialog to choose them
    filter_bar.py                # Filter bar: suggestions, mistake highlighting
    apply_bar.py                 # Pending changes, scope and match options, Apply
    call_view.py, ladder.py       # Calls view and its diagram
    stream_view.py, stream_editor.py  # RTP streams view and its edit form
    navigation.py, info_pages.py  # Bar at the side; Features and Versions pages
    theme.py, widgets.py          # Stylesheet/icons; shared widgets
  about.py                     # Text of the Features and Versions pages
  app.py                       # QApplication entry point
tests/                          # Mirrors core/ + a few GUI-level test files
main.py                          # `python main.py` launcher (no install needed)
build.sh, packetbender.spec       # PyInstaller standalone executable build
```

### Data model

`PcapModel.load(path)` produces a list of `PacketRecord`, one per packet.
Each `PacketRecord` holds:
- the captured bytes, and the current ones if edited (`encode()`)
- `head` — addresses, ports and where the payload is, read from the bytes
- `packet` — the Scapy `Packet` (mutated in place for edits), built when asked for
- `sip` / `rtp` / `sdp` / `xml` — parsed protocol-specific view, `None` if not
  detected. **SIP body containing SDP/XML does NOT set `record.sdp`/`record.xml`**
  — that's a GUI-level concern (the SIP tab's body sub-tabs parse/serialize
  `sip.body` on the fly). `record.sdp`/`record.xml` are only for *standalone*
  non-SIP payloads.
- `manual_fields` — set of `(layer_name, field_name)` the user explicitly
  pinned via the Layers tab's "Auto" checkbox, so length/checksum recompute
  skips them.

`PacketRecord.apply_edits()` is the single choke point for "make the in-memory
packet consistent after any edit": re-serializes sip/rtp/sdp/xml payload if
present, deletes computed length/checksum fields (unless manually pinned) to
force Scapy to recompute them, then calls `finalize_packet()` to clear
Scapy's dissection cache. **Every mutation path (single-packet edit, bulk
edit) must go through this** — don't hand-roll a parallel path.

Payloads are only re-serialized when the parsed view differs from
what the packet holds, and `PcapModel.save()` skips records whose
`is_modified()` is false, so unedited data stays byte-identical. In the GUI,
payload editors are likewise only written back when `_is_edited()`: Qt text
widgets can't hold CRLF or every byte value. `tests/test_lossless_editing.py`
covers this.

### Large captures

Captures with millions of packets must open, so **code that runs for every
packet must not touch `record.packet`, `.sip`, `.rtp` or `.sdp`**: Scapy takes
about 0.5 ms and 5 KB per packet, and these stay in memory once asked for. Use
`head`, `kind`, `payload`, `rtp_header()`, `peek_sip()` and `differs` instead.
Call `release()` on a record after applying edits to it.

- `decode.py` returns `None` for anything unusual (tunnels, fragments), and
  Scapy is used for that packet. `rewrite.py` does the same for edits. Both
  must give exactly what Scapy would; `tests/test_large_captures.py` checks it.
- `PacketTable` works out rows as they're shown. `PacketProxy` sorts and filters
  a list of positions, since `QSortFilterProxyModel` calls back into Python for
  every comparison.
- Checking a filter while it's typed gives up after `QUICK_CHECK_S`; Enter
  checks every packet.
- Rough figures: 300,000 packets open in 7 s with 430 MB; 3.3 million in 100 s
  with 3.7 GB.

### GUI structure

**Records are never edited in place by the GUI.** Every change builds a new
`model.records` list with changed copies swapped in, and `_commit()` puts the
old list on the undo stack. "Unsaved" means `model.records` isn't the list
that was last saved. Don't mutate a record that's in the list: it breaks undo.

**Applying to many packets**: `PacketEditor.write_to()` writes the editor into
a copy of the current record, `diff_records()` compares the two, and
`apply_changes()` replays the result on each record in scope. There is no
separate bulk-edit path. A new kind of editable value needs a `Change`
subclass in `edits.py`. All changes are planned before any is carried out, so
swaps (A -> B with B -> A) work.

**A packet is identified by its position in `model.records`**, never by table
row. Convert with `PacketTable.position_at_row()` / `row_of()`.

Selecting another packet applies a pending edit to its own packet only,
whatever scope is chosen; an invalid edit blocks the switch. Filters aren't
re-evaluated after an edit, so edited packets don't vanish from the list.

`PacketRecord.encode()` remembers the built bytes; `apply_edits()` clears them.
`peek_packet()` gives the Scapy packet without keeping it in memory. An edited
record is `release()`d so the editor reads back its new lengths and checksums.

**Columns and filters share field names.** A column is a standard one (`STANDARD`
in `gui/columns.py`) or any field in `packet_filter.FIELDS`. `header_fields.py`
adds every Scapy layer field the editor shows, reading common ones from bytes;
`tests/test_header_fields.py` checks that they equal the editor's values, which
is what lets a right-click in the editor become a filter or a column. Columns
are saved as JSON in the settings, so don't rename fields without a reason.
Never use a column's number across changes; look it up with `column_index(key)`.

### TCP, calls and streams

**Every change goes through `_commit()`**, which calls `tcp_stream.settle()` to
fix the TCP connections it touched. Don't assign `model.records` directly.
`settle()` works out numbers from what was *captured* (`record.tcp`), not from
the previous numbers, so edits, reverts and undo can't drift apart. A number
the user typed is left alone.

On TCP, `record.sip` is the whole message on the packet where it starts.
`sip_rest` is the end of it that later packets carry; those have `continues` set
and `is_sip_part` true, and aren't edited directly. A packet can end one message
and start another. Resent segments are recognized by their captured numbers;
editing only the original leaves the copy as it was.

**Before and after** compares `model.captured` (the list as loaded, never
changed) with `model.records`. Packets are matched by `record.index`, which
copies keep, so a stream is still the same one after its SSRC and ports change.
Calls are found by Call-ID, and streams are tied to calls by the addresses in SDP.

**In the Calls view, a click only chooses** a message or stream; a double-click
or Enter opens the editor, and a stream's right-click menu is the only way to the
RTP streams view. A click must not scroll the diagram, or the second half of a
double-click lands on another line (`Ladder.mark()` against `set_current()`).

**SDP follows a stream edit** through `sdp_sync.py`, which edits only the lines
that must change. An address shared by several media descriptions isn't changed
under the others, and the sender's payload types stay if the stream coming back
still uses them.

**pcapng**: every block of the file is kept and packets point to theirs
(`record.origin`). Only edited packets are rebuilt. Packet times are copied from
the original block, so a feature that edits times must change `_packet_block()`.

## Bugs found and fixed (read before touching related code)

These were real, user-reported bugs, not
hypotheticals — worth understanding before changing nearby code, since the
underlying traps are non-obvious and easy to reintroduce.

1. **Scapy's `raw_packet_cache`**: after clearing a length/checksum field
   from `layer.fields` to force recompute, Scapy can still silently replay
   the *original captured bytes* for that layer unless you also clear
   `layer.raw_packet_cache` / `raw_packet_cache_fields`. `finalize_packet()`
   in `layer_fields.py` does this. If you ever bypass `apply_edits()`, you
   will hit this again.

2. **pcapng has no single link type**: it belongs to each interface, so
   `model.linktype` is `None` for these files. Scapy's own pcapng reader mixes
   up interfaces when a file has several sections, and its writer loses most of
   the file, which is why `capture_file.py` exists.

3. **Unrecognized/misdissected link-layer type → everything shows as opaque
   `Raw`.** `PcapModel.load()` retries as Ethernet, then bare IP, before
   giving up, and surfaces a warning naming the link-layer type.

4. **The big one — field-corruption bug**: the Layers tab used to reapply
   *every displayed field's text* on Apply, not just the one the user
   edited. Fields that don't round-trip through `str()` → `parse_field_value()`
   unchanged (notably `IP.options`, a list, displayed as `"[]"`) got
   reapplied as the literal 2-character string `"[]"`, which Scapy encodes
   as real header bytes — desyncing the header from its own length/IHL
   field and shifting everything after it. Symptom: editing just an IP
   address corrupted the packet, Wireshark reported a length error on
   reopen. Fixed in `PacketEditor._write_layers`: only touch a
   field if its displayed text actually changed from what was loaded.
   **Any new field-editing code must preserve this "only touch what
   changed" discipline.** Lists and other non-text values are read-only.

5. **PyInstaller + Scapy**: Scapy loads its protocol layer modules dynamically
   at runtime, not via top-level imports PyInstaller's static analysis can
   see. Without `collect_submodules('scapy')` in `packetbender.spec`, the
   packaged binary launches fine but silently fails to dissect almost
   everything. Already handled — just don't remove it.

6. **Qt reentrancy**: repopulating a widget fires its change signals
   synchronously, which once crashed the process natively. The editor and
   packet table use `_loading` / `_quiet` flags to ignore signals they cause
   themselves.

7. **Qt header default sort order is `Descending`**, not `Ascending`, before
   any column is clicked — an undocumented Qt quirk, confirmed by testing.
   `packet_table.py` explicitly sets `header.setSortIndicator(0, Qt.SortOrder.AscendingOrder)`
   on startup to override it.

8. **Lambdas that hold a widget Qt made**: connecting a widget's signal to a
   lambda that uses that same widget is safe only if Python created it. For one
   that Qt made (as `horizontalHeader()` was),
   Python's garbage collector can clear the lambda while it's still connected, and
   the next signal is a segfault. It works until the first collection, so tests
   miss it. Connect a method and look the widget up there, or use `sender()`.

## Design decisions worth knowing (so you don't relitigate them)

- **RTP detection is a heuristic** (`version` bits == 2 in the first byte).
  Scapy has no RTP layer at all, and RTP has no fixed signature to detect it
  by. False positives on arbitrary binary UDP payloads are possible and
  accepted as a tradeoff — documented in the RTP tab's own label text.
- **Filter bar only applies on Enter**, not on every keystroke — this was a
  direct user request (avoid re-scanning the list mid-word). Don't wire it
  back to `textChanged`.
- **The filter bar takes expressions or plain text.** `_is_expression()` in
  `packet_filter.py` decides which was meant. Text copied from packets
  (`a=sendrecv`, `<sip:x@example.com>;tag=1`) must keep working as text, while
  a mistyped expression must raise `FilterError`. A filter matching no packets is
  never applied (user request); `explain_no_match()` says why and suggests a fix.
  To add a field, add it to `FIELDS`; checking and suggestions follow.
- **Editable values must look editable** (direct user request): `ValueDelegate`
  draws them as boxes, and anything read-only without a box and with a lock.
- **Applying happens in the packet editor, not a popup** (direct user
  request). The Apply button always shows how many packets will change.
- **Addresses are validated before Scapy sees them.** Scapy treats an invalid
  one as a hostname and blocks on a DNS lookup.
- **Versions**: changes collect under "Unreleased" in `CHANGELOG.md` until a
  release. A release updates `CHANGELOG.md`, `about.py`, `__version__` and
  `pyproject.toml` together; `tests/test_about.py` checks that they agree. New
  features also belong in `FEATURES` in `about.py`, which users see in the app.

## Testing conventions

- `tests/` mirrors `core/` module-for-module, headless (no Qt event loop
  needed) — these are fast and should cover all business logic.
- GUI tests construct a real `MainWindow` and drive its widgets directly.
  `conftest.py` isolates settings, fails on unexpected dialogs, and deletes
  windows after each test (leftovers make every later test slower).
- A `$DISPLAY` is available in this environment so real `QApplication`
  instances work in tests without needing `QT_QPA_PLATFORM=offscreen`.
- Run everything: `.venv/bin/python -m pytest -q`, or on Windows
  `.venv\Scripts\python -m pytest -q` (venv already has
  scapy/PyQt6/pytest installed — don't recreate it unless it's missing).
- **When fixing a reported bug, reproduce it first against a real
  capture** (or a synthetic packet crafted to match the exact failure
  mode) before touching code, and add a regression test that fails without
  the fix and passes with it — every bug fix in this project's history
  followed that pattern (see commit messages for `git log`).

## Repository and CI

The project is published at https://github.com/HarisBinKhalid/packetbender
(remote `origin`, default branch `master`).

`.github/workflows/tests.yml` runs on every push and pull request to
`master`:
- the test suite on Linux and Windows, each with Python 3.10, 3.11 and
  3.12, with `QT_QPA_PLATFORM=offscreen`
- a smoke test on both that builds the standalone executable (`build.sh` /
  `build.ps1`) and checks that it launches

`master` is protected: changes go through a pull request, and the checks
`test (3.10)`, `test (3.11)`, `test (3.12)` and `build-smoke-test` must pass.
Keep those job names. The Windows jobs run too but aren't required by the rule,
so check them yourself before merging.

CI uses `python -m pytest`, not bare `pytest`: the package isn't installed
there, so `import packetbender` only resolves when the repo root is on
`sys.path`.

## Working agreements

- Working code over long proposals, one commit per logical change.
- Reproduce a bug before fixing it, and check the fix the same way.
- Every change must support both Linux and Windows (see the section above).
- Ask the maintainer before pushing.

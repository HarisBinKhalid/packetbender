# PacketBender

> **This project was built entirely by AI** (no hand-written code) as an
> experiment in AI-driven development. It works and is tested against real
> capture data, but review it with that in mind.
>
> **Contributions welcome** — bug reports, feature requests, and pull
> requests are all encouraged. If you find a case this tool handles wrong,
> please open an issue with steps to reproduce it. **Issues are public:** don't
> attach real captures, which contain addresses, phone numbers and audio.

A small desktop GUI, built on [Scapy](https://scapy.net/) and PyQt6, for
viewing and editing packets inside PCAP files — without hand-editing bytes
or breaking lengths and checksums.

Open a capture, click a packet, and edit it at whatever level makes sense:

- **Every packet**: L2-L4 header fields (Ethernet MACs, IP addresses/TTL,
  UDP/TCP ports, flags, ...) in a generic field table.
- **SIP packets**: headers (`From`, `To`, `Call-ID`, `Contact`, `Via`, ...)
  and the message body as plain text — with a structured **SDP** or
  **XML** editor automatically offered alongside when the body's
  `Content-Type` calls for it.
- **RTP packets**: fixed header fields (sequence number, timestamp, SSRC,
  payload type, marker bit).
- **Standalone SDP or XML payloads**: the same structured editors, for
  packets carrying them outside of a SIP body.
- **Anything else**: the raw payload as text.

Save a new PCAP and `Content-Length`, IP/UDP/TCP length fields, and
checksums are recalculated automatically, unless you explicitly pin a
value.

## Features

- **Edit once, apply anywhere.** Change a value in the packet editor, then
  apply it to this packet, its whole call or RTP stream, the selected
  packets, the filtered ones or all of them. You see how many packets will change before you apply.
  - *Only where the value is the same* changes matching packets only.
  - *The same text appears in the field* replaces just the part you edited,
    e.g. an IP address inside `From` headers that have different tags.
  - *The field exists* overwrites whatever is there.
  - *Also change it on the other side* covers replies, where the address or
    port is on the opposite end.
- **Calls view**: each call as a ladder diagram, next to how it was captured
  if you like. Changed, added and deleted messages are marked, with a summary of
  what changed. Double-click a message to edit it, or right-click an RTP stream
  to go to it.
- **RTP streams view**: loss, jitter, codec and a timeline for each stream
  (Ctrl+wheel zooms, Shift+wheel scrolls),
  before and after your edits. Tick several streams, or use Shift+click and
  Ctrl+click, to compare them. **Edit stream** changes the whole stream at once:
  SSRC, payload type, numbering, addresses, or the audio itself (silence or a WAV
  file for PCMU and PCMA, or another stream's audio with the same codec). The SDP in the call's SIP
  messages can be updated to match.
- **Large captures**: 300,000 packets open in seconds, and files with millions
  open too, at roughly 1 to 1.5 GB of memory per million packets.
- **TCP** sequence numbers are kept right when an edit changes a packet's
  length, and SIP messages that span packets are edited as one.
- **pcapng** files keep their interfaces, comments and name tables.
- **Undo and redo** everything, or revert packets to how they were captured.
- **Your own columns**: show any field or SIP header in the packet list. Use the
  **Columns** button, or right-click a header to change or remove it. Drag
  headers to reorder them.
- **Right-click a value in the editor** to filter by it or to add it as a column.
- **Packet list** with sorting, protocol buttons, and a filter bar (see below).
  Right-click a packet to show only its call, or to duplicate or delete it.
- **Layers tab** (every packet): L2-L4 header fields. Lengths and checksums
  are automatic; type a value or untick "Auto" to set one yourself.
- **SIP, Body, SDP and XML tabs**: edit the start line, add, change or
  remove headers, and edit bodies as text or as SDP lines.
  `Content-Length` is updated for you.
- **RTP tab**: the fixed 12-byte header. RTP has no signature, so detection
  is a best guess (version bits == 2). CSRC lists and header extensions are
  passed through untouched.
- **Payload tab**: anything else, one character per byte.
- Invalid values are caught as you type, before they reach a packet.
- Packets you don't edit are saved back byte for byte.
- Light and dark themes.
- The bar at the side switches between packets, calls and RTP streams. **Features**
  lists what the app can do, and **Versions** what changed in each version.

## Status

Linux and Windows are both supported — the codebase is pure Python
(PyQt6 + Scapy) with no OS-specific code paths. Offline PCAP editing (this
tool's current scope) has no platform-specific dependencies; [Npcap](https://npcap.com/)
is only needed on Windows if live capture is added later.

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/HarisBinKhalid/packetbender.git
cd packetbender
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

Or, after installing the package (`pip install .`):

```bash
packetbender
```

1. Open a capture: drop it on the window, browse for it, or run
   `python main.py capture.pcap`.
2. Double-click a packet to open the editor, and change any value.
3. Choose which packets to **apply to**, check the count on the button, and
   apply. Selecting another packet applies the edit to its own packet only.
4. **Save** writes a new file the first time, and updates that file after
   that.

### Filters

Type in the filter bar and press Enter. Suggestions appear as you type: use
the arrow keys and Enter, or Tab for the first one. The bar turns green
when a filter will show something, and red with the reason when it's wrong or
matches nothing. A red filter isn't applied.

| Filter | Shows |
| --- | --- |
| `ip.addr == 10.0.0.1` | Packets to or from an address (`10.0.0.0/24` works too) |
| `sip.method == INVITE` | INVITE requests and their responses |
| `sip.call_id contains abc` | Any SIP header, with `_` in place of `-` |
| `tcp.flags contains R` | Any header field the editor shows |
| `port >= 5060 and not rtp` | Combine with `and`, `or`, `not` and `( )` |
| `edited` | Packets you've changed |
| `any other text` | Packets containing that text anywhere |

| Shortcut | Action |
| --- | --- |
| Ctrl+O / Ctrl+S / Ctrl+Shift+S | Open / save / save as |
| Ctrl+F | Filter packets (Enter to apply, Esc to clear) |
| Ctrl+Enter | Apply the edit |
| Ctrl+Z / Ctrl+Shift+Z or Ctrl+Y | Undo / redo |
| Enter / Delete | Edit / delete the selected packets |
| Ctrl+1 / Ctrl+2 / Ctrl+3 | Packets / calls / RTP streams |
| F1 | List of features |

## Standalone executable (no Python/terminal needed to run)

For end users who shouldn't need to open a terminal, activate a venv, or
have Python installed at all, build a single self-contained executable
with [PyInstaller](https://pyinstaller.org/):

Linux / macOS:

```bash
./build.sh
```

Windows (PowerShell):

```powershell
.\build.ps1
```

Either script creates its own build venv (if one doesn't exist), installs
dependencies plus PyInstaller, and produces `dist/packetbender` (Linux/macOS)
or `dist\packetbender.exe` (Windows) — a single file bundling Python, PyQt6,
and Scapy. Hand that file to a user and they just run it (double-click in a
file manager/File Explorer, or run it from a terminal); no setup steps on
their end.

On Linux, the app adds itself to your applications menu when built or first
run, which gives it its icon in the dock and file manager. If you move the
file, run it once from the new place. `packetbender --uninstall` removes the
entry.

The build itself still needs Python (that's a one-time step for
whoever *builds* the executable, not for whoever *runs* it). The result
is platform-specific — a Linux build only runs on Linux, and a Windows
build only runs on Windows — so building for both requires running the
matching script on a machine (or CI runner) of that OS.

## Running tests

```bash
pip install -r requirements.txt pytest
pytest
```

Core parsing/serialization (SIP, SDP, RTP, XML, generic layer fields,
shared edits) and PCAP load/save logic are unit tested independently of the
GUI (`tests/`).

## Project layout

```
packetbender/
  core/
    sip_message.py    # SIP header/body parsing and serialization
    sdp_message.py      # SDP session-description line parsing/serialization
    rtp_message.py       # Minimal RTP fixed-header dissector + detection heuristic
    xml_message.py        # XML detection, validation, and pretty-printing
    layer_fields.py         # Generic L2-L4 field introspection/editing for any packet
    edits.py                 # Work out what an edit changed and replay it on other packets
    packet_filter.py          # Filter language: parsing, checking, suggestions
    pcap_model.py             # PCAP load/save + checksum/length recalculation via Scapy
  gui/
    main_window.py            # Files, undo history, filtering; ties the parts together
    columns.py                 # Packet list columns, and the dialog to choose them
    navigation.py              # Bar at the side
    info_pages.py               # Features and Versions pages
    call_view.py, stream_view.py  # Calls, and RTP streams
    packet_table.py            # Packet list: model, sorting, filtering
    packet_editor.py            # Editor panel: Layers/SIP/Body/SDP/XML/RTP/Payload tabs
    filter_bar.py                # Filter bar with suggestions
    apply_bar.py                 # What changed, which packets get it, and how many
    theme.py                      # Colours, stylesheet, icons
    widgets.py                     # Small shared widgets
  about.py                    # Text of the Features and Versions pages
  app.py                      # Application entry point
tests/                        # Unit tests for the core (non-GUI) logic
main.py                       # Convenience launcher (python main.py)
build.sh                      # Builds a standalone executable on Linux/macOS (see below)
build.ps1                     # Builds a standalone executable on Windows (see below)
assets/packetbender.ico       # Windows executable icon, made by tools/make_icon.py
packetbender.spec             # PyInstaller build spec shared by build.sh and build.ps1
```

## License

[MIT](LICENSE)

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Syntax highlighting for the raw SIP body/header editor.
- Dissection of RTP CSRC lists and header extensions (currently passed through as opaque payload).

## [0.6.0] - 2026-12-24

### Added
- **Choose your own columns.** Add any field or SIP header to the packet list, change what a column shows or is called, drag columns into order, and remove them. Use the Columns button or right-click a header. Your choice is remembered.
- **Right-click a value in the packet editor** to show only, or hide, packets with that value, on its own or on top of the current filter, or to add it as a column. The packet list's menu can filter by any column in the same way.
- Every header field the editor shows can be used in filters, such as `ip.id`, `tcp.flags`, `vlan.vlan` and `arp.op`, as can the SIP start line and every type of SDP line.
- A navigation bar at the side for Packets, Calls and RTP streams, replacing the buttons above the list. It also has a Features page, a Versions page and the version number.
- **Calls view**: every call in the capture with its status and length, drawn as a ladder diagram of its messages and RTP streams, which scrolls sideways when there are many hosts. Double-click a message to edit it, or right-click a stream to go to it.
- **RTP streams view**: codec, loss, jitter and other figures for each stream, a timeline you can zoom and scroll, and its packets.
- **Before and after**: calls and streams are compared with how they were captured. Changed, added and deleted messages are marked, with a summary of what changed and in how many packets. Calls can be shown side by side.
- **Edit a whole RTP stream**: SSRC, payload type, first sequence number and timestamp, closing gaps, addresses and ports. Replace the audio with silence or a WAV file (PCMU and PCMA), or with the audio of another stream of the same codec. PCMU and PCMA can be converted to each other.
- **Keep SDP in step with an edited stream**: when a stream's address, port or payload type changes, the SDP in the call's SIP messages can be updated along with it. If you don't choose to, you're asked before applying.
- **Compare several RTP streams at once**: tick their checkboxes, or use Shift+click and Ctrl+click. Their timelines, figures and packets are shown together, with the worst loss, jitter and gaps marked.
- Apply an edit to the whole call or RTP stream a packet belongs to.
- SIP messages that span several TCP packets are shown and edited as one message.
- **Windows support**: `build.ps1`, a PowerShell counterpart to `build.sh`, builds a standalone `dist\packetbender.exe` via the same `packetbender.spec` PyInstaller spec used on Linux/macOS. No application code changes were needed — `packetbender/core` and `packetbender/gui` were already pure Python with no OS-specific paths; verified by running the full test suite (71 passed), the PyInstaller build, and the resulting executable on Windows 11. README now documents Windows-specific install/build steps (`.venv\Scripts\Activate.ps1`, `.\build.ps1`) alongside the existing Linux/macOS ones.
- **Apply an edit to many packets from the packet editor.** Change any value, then choose this packet, the selected, the filtered or all packets. A live count shows how many will change. Edits can match the same value, matching text inside a value, or overwrite anything, and addresses and ports can be changed in both directions of a conversation at once. Works for layer fields, SIP start lines and headers, SDP/body lines, RTP fields and payloads.
- **Filters**, in the style of Wireshark's: `ip.src == 10.0.0.1 and not rtp`, `sip.method == INVITE`, `sip.from contains alice`. Every SIP header in the capture can be used. Searching for plain text still works.
- The filter bar suggests fields, comparisons and values from the capture as you type. It turns green for a filter that shows something, and red with an explanation, often with a one-click fix, for one that is wrong or matches nothing. Those are never applied, so the list keeps showing the last good filter.
- Undo and redo for every change.
- Duplicate, delete and revert-to-captured, from the packet list's right-click menu.
- "Show only this call" and "Show only packets with this address/port".
- Protocol filters with counts, and a filter for edited packets.
- Light and dark themes, following the system setting until you choose one.
- Start screen with recent files, drag and drop, and opening a file from the command line.
- Save to the same file again with Ctrl+S, and save only the filtered packets.
- A prompt before closing or opening another file with unsaved changes.
- Progress with a cancel button when opening or editing large captures.
- New logo: a packet bending sideways. The Windows executable has it as its icon.
- On Linux, the packaged app adds itself to the applications menu, which also gives it its icon in the dock and file manager. `packetbender --uninstall` removes the entry.
- CI runs the tests and builds the executable on Windows as well as Linux.

### Changed
- **Large captures open many times faster and use far less memory.** 300,000 packets now take seconds instead of minutes, and captures with millions of packets open instead of crashing. Sorting, filtering, selecting everything and applying an edit to all packets are faster too.
- Protocols such as ICMPv6, ESP, SCTP and OSPF are named in the packet list instead of being shown as "Ether".
- Values you can edit look like input boxes and open with a single click. Edits are checked as you type; Esc cancels. Values you can't edit are plain and marked with a lock, including `Content-Length`, which is always updated for you.
- Redesigned interface. Edited packets, and values not applied yet, are highlighted.
- Packets are numbered from 1 and timed from the start of the capture, as in Wireshark. Hover over a time for the full date.
- Values are validated as you type, with the reason shown next to the Apply button. Selecting another packet with an invalid edit keeps you on that packet instead of discarding the edit.
- List-type fields such as IP options are read-only, since editing them as text corrupted packets.
- ICMP checksums are recalculated like the others.
- Saving now writes packets you didn't edit back byte-for-byte. Previously every packet had its lengths and checksums recalculated on save, edited or not.

### Fixed
- The size shown for UDP and TCP payloads included the padding of short Ethernet frames.
- pcapng files were saved as classic pcap, even when named `.pcapng`, losing interface details, comments and name tables. They are now saved as pcapng with all of that kept. Saving one as `.pcap` says what is lost.
- Changing the length of a TCP packet left the rest of the connection with wrong sequence and acknowledgement numbers.
- Editing a SIP message that shared a TCP packet with another message, or continued in the next packet, wrote a wrong `Content-Length`.
- Edited packets that grew were saved with an original length smaller than their contents.
- Timestamps in nanosecond captures were rounded to microseconds when saved, and captures with an unknown link-layer type couldn't be saved.
- Both build scripts checked only "does `.venv` exist," not "is it a venv for *this* OS" — a `.venv` carried over from a checkout on the other platform (e.g. Linux's `bin/` copied onto a Windows machine, which has `Scripts/` instead) would pass that check and then fail on the first `pip`/`pyinstaller` call. Both scripts now check for the platform-specific interpreter path (`.venv/bin/python` / `.venv\Scripts\python.exe`) and recreate the venv if it's missing.
- Layers tab edits were silently discarded when selecting another packet, saving, or opening Bulk Edit without pressing Apply first.
- Saving converted CRLF line endings in SIP bodies to LF, even in packets nobody edited. Applying an edit also altered line endings and some binary bytes in payloads that weren't themselves edited.
- SIP messages using the compact `l` header gained a second, conflicting `Content-Length` header; the existing header is now updated instead.
- Changing a Layers tab field back to its earlier value after applying was ignored.
- After switching packets with unapplied edits, the list highlighted the previous packet instead of the one being edited.
- Applying the editor after a Bulk Edit could undo the bulk change on the open packet.
- An invalid value (e.g. an incomplete IP address) raised an uncaught error on Apply, after a DNS lookup for it.
- Edits made in the SIP body text were lost if the SDP tab was open when applying, and the other way round.
- Build scripts failed after the project folder was renamed or moved.

### Removed
- The separate Bulk Edit dialog, replaced by applying from the packet editor.

## [0.5.0] - 2026-08-04

### Added
- **Standalone executable build** (`build.sh` + `packetbender.spec`): produces a single self-contained `dist/packetbender` binary via PyInstaller, bundling Python/PyQt6/Scapy, so end users can run the app without a terminal, a venv, or Python installed at all. Every scapy submodule is force-included (`collect_submodules`) since scapy loads its protocol layers dynamically at runtime rather than via imports PyInstaller's static analysis can see - without that, the packaged binary would launch fine but fail to dissect most non-trivial protocols. Verified the built binary launches and runs cleanly standalone.
- A close ("✕") button on the editor panel, so it can be explicitly dismissed instead of only being resizable. Double-clicking any packet row still reopens it (and reopens it if it was closed, not just resized down).
- **Bulk Edit** (new toolbar action): apply one field change across every matching packet instead of editing packets one at a time - e.g. replace a `Call-ID` across every SIP message in a call, or set the source IP for every packet in a capture. Supports two targets (a SIP header, or a scalar L2-L4 field on Ethernet/IP/IPv6/UDP/TCP), an optional "old value" filter (blank matches every packet that has the field), and a scope of either all packets or only the currently filtered ones (`packetbender.core.bulk_edit`, `packetbender.gui.bulk_edit_dialog`).
- **Bulk Edit live preview**: the dialog now shows "This will change N packet(s)" as you type, updated on every field/scope change, so a too-narrow "old value" filter is obvious before committing to the edit rather than only visible in the after-the-fact confirmation.
- The window title now persistently shows the name of the currently open capture (e.g. `PacketBender — Packet Editor — capture.pcap`), instead of only a status-bar message that gets overwritten as soon as you select a packet.

### Changed
- The editor panel now starts closed by default on launch, rather than open with nothing selected. Double-click any packet row to open it.
- README now leads with a note that the project was built entirely by AI and an invitation for community bug reports/contributions/pull requests.
- Added `HANDOFF.md`: an internal design/context document (architecture, mutation choke points, known bug traps, testing conventions) aimed at whoever - human or AI - picks up development next.

### Fixed
- Switching the Bulk Edit dialog's "Layer" dropdown while on the Generic Field page could abort the whole application (a native Qt crash, not a Python exception) - repopulating the "Field" dropdown fired its `currentTextChanged` signal mid-mutation, reentrantly triggering the live-preview update while the combo box was in a transient, half-populated state. Fixed by blocking signals during the repopulate and updating the preview once, explicitly, afterward.
- The packet list defaulted to sorted by packet number *descending* instead of ascending - Qt's header defaults to a descending sort indicator on column 0 before any column has been clicked, which this now overrides explicitly on startup.
- The filter bar applied on every keystroke; it now only filters when Enter is pressed (or the Clear button is used), so typing doesn't repeatedly re-scan the packet list mid-word.
- The Info column showed bare SIP response lines (`SIP/2.0 200 OK`) with no indication of which request they answered, unlike Wireshark. It now appends the method from the `CSeq` header, e.g. `SIP/2.0 200 OK (INVITE)` or `SIP/2.0 200 OK (UPDATE)` (`SipMessage.is_response()` / `SipMessage.cseq_method()`).
- **Editing any single field in the Layers tab (e.g. an IP address) corrupted the packet and produced a length error when reopened in Wireshark.** Apply re-sent every displayed field's text back through `setattr`, not just the one actually edited - fields that don't round-trip through plain text unchanged (like `IP.options`, a list displayed as `"[]"`) got reapplied as that literal string, encoding garbage bytes into the header and desyncing it from the length/IHL fields, which shifted every field after it. Apply now only touches a field if its text actually changed.

## [0.4.0] - 2026-08-03

### Added
- **Sortable packet list columns**: click a header to sort ascending/descending; numeric columns (#, Time, Length, Src/Dst Port, TTL) sort by value rather than as text, so "2" sorts before "10".
- **Show/hide columns**: right-click the packet list header for a checklist of available columns. Two new optional columns (Src Port, Dst Port, TTL) are added, hidden by default to match the previous look.
- **Filter bar** above the packet list: searches both the visible column text and deeper packet content that isn't shown in any column (SIP headers/body, SDP lines, RTP fields, XML text) via `PacketRecord.searchable_text()`.

### Changed
- Packet list protocol column now shows plain `SIP` (matching Wireshark) instead of `SIP/UDP`/`SIP/TCP`, and `SIP/SDP` specifically when the body's `Content-Type` is `application/sdp`.

### Fixed
- The editor panel could be dragged fully closed via the splitter with no way to reopen it. The splitter no longer allows collapsing it to zero, and double-clicking any packet row now also snaps the panel back to a usable size as a fallback.
- Selecting a packet row after sorting or filtering the list previously assumed visual row position matched the packet's underlying record index - now broken by design once sorting/filtering exist. Row selection now resolves the actual record via a stable identity stored per row, independent of visual position.

## [0.3.0] - 2026-07-31

### Added
- **SDP editing**: a structured table of `type=value` lines (`v=`, `o=`, `c=`, `m=`, `a=`, ...), preserving line order (`packetbender.core.sdp_message`). Offered as an "SDP Fields" sub-tab nested in the SIP tab whenever the body's `Content-Type` is `application/sdp` (or the body looks like SDP with no Content-Type present), and as a standalone top-level "SDP" tab for packets carrying SDP outside of SIP.
- **XML editing**: a text editor with a "Validate / Pretty-print" button that reformats via `xml.dom.minidom` and reports parse errors instead of silently mangling malformed input (`packetbender.core.xml_message`). Offered as an "XML" sub-tab nested in the SIP tab for XML-typed bodies (PIDF presence documents, MESSAGE/REFER bodies, etc.), and as a standalone top-level "XML" tab for other packets.
- `SipMessage.content_type()` helper reading (and normalizing) the `Content-Type` header, with a fallback to the SIP compact form `c`.
- Packet list protocol column now shows `SDP` / `XML` for standalone payloads of those types, matching the existing `SIP`/`RTP` labels.

### Fixed
- Packets whose capture link-layer type Scapy couldn't dissect (or that crashed mid-dissection) were silently shown as opaque `Raw` bytes with no Ethernet/IP/UDP/TCP fields — the Layers tab was empty and Source/Destination were blank for every packet. Loading now retries such packets as Ethernet, then as bare IP, before giving up, and surfaces a warning dialog naming the offending link-layer type when packets remain undissectable instead of failing silently.
- Opening a **pcapng** file (as opposed to classic pcap) crashed with `'PcapNgReader' object has no attribute 'linktype'` before a single packet was read — pcapng stores link-layer type per-interface rather than as one top-level value, which the loader wasn't accounting for.

## [0.2.0] - 2026-07-31

### Changed
- **Project renamed from SIPEdit to PacketBender**, reflecting scope beyond SIP: the tool now edits any packet's L2-L4 header fields, not just SIP payloads. Package import path changed from `sipedit` to `packetbender`; console script changed from `sipedit` to `packetbender`.

### Added
- **Layers tab**: generic L2-L4 header field editor available for every packet (Ethernet, IP/IPv6, UDP, TCP), not just ones with a recognized application payload. Length/checksum fields default to automatic recalculation on save, with a per-field "Auto" checkbox to pin an explicit value instead (`packetbender.core.layer_fields`).
- **RTP tab**: minimal RTP (RFC 3550) fixed-header dissector and editor covering version, padding, extension, marker, payload type, sequence number, timestamp, and SSRC (`packetbender.core.rtp_message`). Detection is heuristic (RTP has no fixed signature); CSRC list and header extensions are preserved untouched as part of the media payload.
- **Raw Payload tab**: fallback editor for any packet payload not recognized as SIP or RTP, shown as Latin-1 text for lossless byte-level editing.
- Manual field pinning: edits to computed length/checksum fields made via the Layers tab persist through save instead of being silently overwritten.

## [0.1.0] - 2026-07-31

### Added
- Initial release: PyQt6 GUI for browsing packets in a PCAP file, Wireshark-style.
- Automatic SIP payload detection (INVITE, ACK, BYE, REGISTER, and other standard methods/responses).
- Header table editor supporting add/edit/remove of arbitrary SIP headers (From, To, Call-ID, Contact, Via, etc.), including duplicate headers such as multiple `Via` lines.
- Raw body editor with automatic `Content-Length` recalculation on save.
- Automatic recalculation of IP/UDP/TCP length and checksum fields via Scapy when a packet's payload is edited.
- Save edited packets to a new PCAP file.
- Core SIP parsing/serialization (`sipedit.core.sip_message`) and PCAP load/save (`sipedit.core.pcap_model`), unit tested independently of the GUI.
- Linux support via PyQt6 + Scapy (pure Python, no native raw-capture dependency required for offline file editing).

"""What the Features and Versions pages say.

When releasing, add the version here, in CHANGELOG.md, in pyproject.toml and
in ``packetbender/__init__.py``. ``tests/test_about.py`` checks they agree.
"""

from __future__ import annotations

from typing import NamedTuple

PROJECT_URL = "https://github.com/HarisBinKhalid/packetbender"


class Topic(NamedTuple):
    icon: str  # in theme.py
    title: str
    features: tuple[tuple[str, str], ...]  # (what, how)


class Version(NamedTuple):
    number: str
    date: str
    summary: str
    new: tuple[str, ...] = ()
    improved: tuple[str, ...] = ()
    fixed: tuple[str, ...] = ()


FEATURES = (
    Topic("edit", "Edit packets", (
        ("Change any value", "Double-click a packet, then click a value that sits in a box. "
         "Lengths and checksums are recalculated for you."),
        ("Set a length or checksum yourself", "In the Layers tab, type over the value or "
         "untick Auto."),
        ("SIP, SDP and XML", "Edit the start line, add or remove headers, and change bodies as "
         "text or line by line. Content-Length follows."),
        ("RTP and other payloads", "Edit the RTP header, or any other payload byte for byte."),
        ("Duplicate, delete or revert", "Right-click one or more packets."),
        ("Undo and redo", "Every change can be undone, however many packets it touched."),
    )),
    Topic("copy", "Change many packets at once", (
        ("Apply one edit widely", "Edit one packet, then choose under Apply to: its call or "
         "stream, the selected, the filtered or all packets. The button shows how many change."),
        ("Choose what counts as a match", "The same value, the same text inside a value, or "
         "anything in that field."),
        ("Both directions", "Tick “Also change it on the other side” to follow an address or "
         "port into the replies."),
        ("TCP stays consistent", "Sequence numbers and acknowledgements are renumbered when a "
         "packet's length changes."),
    )),
    Topic("filter", "Find packets", (
        ("Filter like in Wireshark", "For example  ip.addr == 10.0.0.1 and sip.method == INVITE. "
         "Suggestions appear as you type."),
        ("Search for text", "Type any text to find packets containing it."),
        ("Filter by clicking", "Use the protocol buttons, or right-click a packet to show only "
         "its call or address."),
        ("Filter by a value in the editor", "Right-click it to show only, or hide, packets with "
         "the same value."),
        ("Choose your columns", "Use the Columns button, or right-click a value in the editor to "
         "add it as a column. Right-click a column's header to change or remove it."),
        ("Arrange the list", "Click a header to sort, or drag it to move the column."),
    )),
    Topic("calls", "Follow calls", (
        ("See a call as a diagram", "Open Calls to see each call's messages and RTP streams in "
         "order. Double-click a message to edit it, or right-click a stream to go to it."),
        ("Compare before and after", "Choose Side by side to see the call as captured next to "
         "how it is now, with every change marked."),
    )),
    Topic("streams", "Work with RTP streams", (
        ("Check quality", "Open RTP streams for loss, jitter, gaps and a timeline."),
        ("Look closely at a long stream", "Zoom the timeline with its buttons or Ctrl+wheel, and "
         "scroll it with Shift+wheel."),
        ("Compare several streams", "Tick their checkboxes, or use Shift+click and Ctrl+click."),
        ("Edit a whole stream", "Change the SSRC, payload type, numbering, addresses and ports "
         "of every packet in it."),
        ("Keep SDP in step", "Tick “Also update the SDP” so the call's SIP messages describe the "
         "edited stream."),
        ("Replace the audio", "Use silence, a WAV file or another stream's audio, and convert "
         "between PCMU and PCMA."),
    )),
    Topic("save", "Open and save", (
        ("Your original is safe", "The first save asks for a new file. Packets you didn't edit "
         "are written back byte for byte."),
        ("pcap and pcapng", "pcapng files keep their interfaces, comments and name tables."),
        ("Save part of a capture", "Filter the list, then use the arrow next to Save."),
        ("Large captures", "Files with millions of packets open, memory permitting."),
    )),
)

SHORTCUTS = (
    ("Ctrl+O", "Open a capture"),
    ("Ctrl+S", "Save"),
    ("Ctrl+Shift+S", "Save as"),
    ("Ctrl+F", "Filter packets"),
    ("Ctrl+Enter", "Apply the edit"),
    ("Ctrl+Z", "Undo"),
    ("Ctrl+Shift+Z or Ctrl+Y", "Redo"),
    ("Enter", "Edit the selected packet"),
    ("Delete", "Delete the selected packets"),
    ("Ctrl+1, 2, 3", "Packets, Calls, RTP streams"),
    ("F1", "This page"),
)

VERSIONS = (
    Version("0.6.0", "2026-12-24", "Calls, RTP streams and very large captures", new=(
        "Calls view: every call as a diagram, next to how it was captured.",
        "RTP streams view: quality figures, timelines, and comparing several streams at once.",
        "Edit a whole RTP stream, including its audio, and update the SDP to match.",
        "Apply an edit to a call, a stream, the selected, the filtered or all packets.",
        "Filters in the style of Wireshark, with suggestions and explanations of mistakes.",
        "Undo and redo, duplicate, delete, and revert to captured.",
        "Windows support, light and dark themes, and recent files.",
        "Features and Versions pages.",
    ), improved=(
        "A new design, with a navigation bar at the side.",
        "Captures open many times faster and use far less memory. Millions of packets now open.",
        "Values that can be edited look like input boxes.",
        "Packets you don't edit are saved back byte for byte.",
    ), fixed=(
        "pcapng files were saved as pcap, losing comments and interface details.",
        "Editing a TCP packet's length broke the rest of the connection.",
        "Line endings and some binary bytes changed in payloads nobody edited.",
        "Edits were lost when selecting another packet or saving before applying them.",
    )),
    Version("0.5.0", "2026-08-04", "Runs without installing Python", new=(
        "A standalone executable.",
        "Bulk edit, with a live count of the packets it would change.",
        "The window title shows the open file.",
    ), improved=("Filters apply when you press Enter, not on every key.",), fixed=(
        "Editing one field could corrupt the packet's other fields.",
        "SIP responses now say which request they answer.",
    )),
    Version("0.4.0", "2026-08-03", "Sorting and filtering", new=(
        "Sort the packet list by any column, and choose which columns to show.",
        "A filter bar that also searches SIP, SDP, RTP and XML content.",
    ), fixed=("A closed editor panel couldn't be opened again.",)),
    Version("0.3.0", "2026-07-31", "SDP and XML", new=(
        "Edit SDP line by line, and XML with checking and formatting.",
    ), fixed=(
        "pcapng files couldn't be opened.",
        "Captures with a mislabelled link type showed no addresses.",
    )),
    Version("0.2.0", "2026-07-31", "Renamed from SIPEdit to PacketBender", new=(
        "Edit Ethernet, IP, UDP and TCP fields of any packet.",
        "Edit RTP headers and raw payloads.",
        "Set lengths and checksums yourself.",
    )),
    Version("0.1.0", "2026-07-31", "First version", new=(
        "Open a capture, edit SIP headers and bodies, and save a new one.",
        "Lengths and checksums are recalculated automatically.",
    )),
)

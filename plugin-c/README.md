# DHCP Transactions — native C stats-table plugin

A C port of [`dhcp_conversation.lua`](../dhcp_conversation.lua). Instead of
aligned text in a Lua `TextWindow`, it adds a **real, sortable Qt table** at:

> **Statistics → DHCP Transactions**

One row per DHCP transaction id, with click-to-sort columns:

| Transaction ID | Client MAC | Requested IP | Discover | Offer | Request | Decline | ACK | NAK | Release | Inform | Other | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|

`Status` summarises the handshake per transaction:

- **DORA complete** — Discover + Offer + Request + ACK all seen
- **No response** — no Offer, ACK or NAK
- **Incomplete** — anything in between

Sort by `Status` to reproduce the Lua script's *Completed DORA / Missing DORA /
No response* views. It also works in `tshark`: `tshark -q -z dhcp,conv -r file.pcap`.

## Why a C plugin is heavier than the Lua script

The Lua script is a single file you drop into a plugins folder. A **C plugin is
a compiled shared library** that must be built against the **exact Wireshark
version** you run — there is no "drop-in" `.c` file. The code here was written
against the Wireshark **master** API (`register_stat_tap_table_ui`,
`stat_tap_*`, `proto_find_first_finfo`, `fvalue_to_string_repr`); on an older
release a few signatures may differ slightly.

### How it reads the DHCP fields (the non-obvious part)

The built-in `dhcp` tap only hands listeners the **message-type string** — not
the transaction id, MAC, or requested IP. Those have to be read from the
protocol tree. But a stats-table dialog registers its tap with no flags, and the
tree is built *non-visible*, so those fields are normally "faked" (absent).

To get around that, the plugin registers a tiny **always-on companion listener**
whose display filter references all four fields
(`dhcp.id || dhcp.hw.mac_addr || dhcp.option.requested_ip_address ||
dhcp.option.dhcp`). Wireshark primes the shared dissection with *every*
listener's filter before dissecting, so this listener's presence forces the tree
to be built and de-fakes exactly those fields for every retap — including the
one the dialog triggers. See the long comment in the `.c` file.

> Trade-off: the companion listener forces protocol-tree construction whenever
> taps run, a small performance cost on large captures.

## Build

Wireshark plugins build inside the Wireshark source tree.

```bash
# 1. Get a Wireshark source tree matching your installed version, e.g.:
git clone https://github.com/wireshark/wireshark.git
cd wireshark

# 2. Copy this plugin in:
cp -r /path/to/Wireshark-DHCP/plugin-c plugins/epan/dhcp_conversation

# 3. Register it with the build. Edit CMakeLists.txt at the repo root and add
#    to the PLUGIN_SRC_DIRS list (near the other plugins/epan/* entries):
#        plugins/epan/dhcp_conversation
#    (Look for the existing "plugins/epan/gryphon" line and copy its style.)

# 4. Configure and build just the plugin:
mkdir build && cd build
cmake ..
cmake --build . --target dhcp_conversation
```

The resulting `dhcp_conversation.so` / `.dll` lands under
`build/run/plugins/<version>/epan/`. Copy it into your Wireshark personal plugin
folder and restart Wireshark:

- **Linux:** `~/.local/lib/wireshark/plugins/<major.minor>/epan/`
- **Windows:** `%APPDATA%\Wireshark\plugins\<major.minor>\epan\`
- **macOS:** `~/Library/Application Support/Wireshark/plugins/<major.minor>/epan/`

Confirm it loaded under **Help → About Wireshark → Plugins** (look for
`dhcp_conversation`), then open a DHCP capture and choose
**Statistics → DHCP Transactions**.

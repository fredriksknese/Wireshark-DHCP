# Wireshark-DHCP

Wireshark tooling for analysing DHCP captures, grouped by transaction id. Useful
for spotting completed/incomplete DORA handshakes, clients that never got a
response, MAC ↔ requested-IP mappings, and per-message-type counts.

I use this with a capture that contains only DHCP packets.

There are two implementations:

## 1. Lua script — `dhcp_conversation.lua`

Zero build, drop-in. Registers menu entries under **Tools → DHCP**:

- **All transactions**
- **Completed DORA** (Discover + Offer + Request + ACK all seen)
- **Missing DORA**
- **No Offer, Ack or Nak**

Each opens a window with an aligned, monospaced table — one row per transaction
id, columns for the message-type counts plus HW address and requested IP. Only
the message-type columns that actually occur in the capture are shown.

**Install:** copy `dhcp_conversation.lua` to your Wireshark plugins folder, e.g.
`C:\Users\XXX\AppData\Roaming\Wireshark\plugins\4.2`, then restart Wireshark (or
Analyze → Reload Lua Plugins).

> Note: ~500k packets takes around 60 seconds to render.

## 2. Native C plugin — `plugin-c/`

A compiled plugin that adds a **real, sortable Qt table** at
**Statistics → DHCP Transactions** — one row per transaction id with
click-to-sort columns and a per-transaction `Status` (DORA complete / No
response / Incomplete). Also works in `tshark`: `tshark -q -z dhcp,conv -r file.pcap`.

Unlike the Lua script it is **not** drop-in: a C plugin is a shared library that
must be compiled against your exact Wireshark version. See
[`plugin-c/README.md`](plugin-c/README.md) for build and install steps and notes
on how it reads the DHCP fields.

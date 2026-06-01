# CMakeLists.txt
#
# Build file for the "dhcp_conversation" Wireshark tap plugin.
# Drop this directory into a Wireshark source tree under plugins/epan/
# (see README.md for the exact steps).
#
# SPDX-License-Identifier: GPL-2.0-or-later

include(WiresharkPlugin)

# Plugin name and version info (major minor micro extra)
set_module_info(dhcp_conversation 0 0 1 0)

set(TAP_SRC
	packet-dhcp-conversation.c
)

add_wireshark_tap_plugin_library(dhcp_conversation)

#
# Editor modelines  -  https://www.wireshark.org/tools/modelines.html
#
# Local variables:
# c-basic-offset: 8
# tab-width: 8
# indent-tabs-mode: t
# End:
#
# vi: set shiftwidth=8 tabstop=8 noexpandtab:
# :indentSize=8:tabSize=8:noTabs=false:
#

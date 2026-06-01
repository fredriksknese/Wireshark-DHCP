/* packet-dhcp-conversation.c
 *
 * Wireshark plugin: a native, sortable GUI table of DHCP transactions.
 *
 * This is a C port of dhcp_conversation.lua. Instead of writing aligned text
 * into a Lua TextWindow, it registers a "stats table" (register_stat_tap_table_ui)
 * which Wireshark renders as a real Qt table under
 *   Statistics -> DHCP Transactions
 * with click-to-sort columns, one row per DHCP transaction id.
 *
 * Columns: Transaction ID | Client MAC | Requested IP |
 *          Discover Offer Request Decline ACK NAK Release Inform Other | Status
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <glib.h>

#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/epan_dissect.h>
#include <epan/tap.h>
#include <epan/stat_tap_ui.h>
#include <epan/ftypes/ftypes.h>
#include <epan/stat_groups.h>

/* ---- Column layout -------------------------------------------------------- */
enum {
	COL_TXID = 0,
	COL_MAC,
	COL_REQIP,
	COL_DISCOVER,
	COL_OFFER,
	COL_REQUEST,
	COL_DECLINE,
	COL_ACK,
	COL_NAK,
	COL_RELEASE,
	COL_INFORM,
	COL_OTHER,
	COL_STATUS,
	N_COLS
};

static stat_tap_table_item dhcp_conv_fields[] = {
	{ TABLE_ITEM_STRING, TAP_ALIGN_LEFT,  "Transaction ID", "%-12s" },
	{ TABLE_ITEM_STRING, TAP_ALIGN_LEFT,  "Client MAC",     "%-20s" },
	{ TABLE_ITEM_STRING, TAP_ALIGN_LEFT,  "Requested IP",   "%-16s" },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Discover",       "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Offer",          "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Request",        "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Decline",        "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "ACK",            "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "NAK",            "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Release",        "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Inform",         "%u"    },
	{ TABLE_ITEM_UINT,   TAP_ALIGN_RIGHT, "Other",          "%u"    },
	{ TABLE_ITEM_STRING, TAP_ALIGN_LEFT,  "Status",         "%-14s" },
};

static const char *TABLE_NAME = "DHCP Transactions";

/* Map a transaction id -> row index (+1, so that 0 means "not present"). */
static GHashTable *row_by_txid;

/* Cached header-field ids for the four DHCP fields we read from the tree.
 * -1 = not looked up yet, -2 = looked up but not found. */
static int hf_txid  = -1;
static int hf_mac   = -1;
static int hf_reqip = -1;
static int hf_type  = -1;

static void
ensure_hfids(void)
{
	header_field_info *h;

	if (hf_txid != -1)
		return;

	h = proto_registrar_get_byname("dhcp.id");
	hf_txid = h ? h->id : -2;
	h = proto_registrar_get_byname("dhcp.hw.mac_addr");
	hf_mac = h ? h->id : -2;
	h = proto_registrar_get_byname("dhcp.option.requested_ip_address");
	hf_reqip = h ? h->id : -2;
	h = proto_registrar_get_byname("dhcp.option.dhcp");
	hf_type = h ? h->id : -2;
}

/* Return the first field_info for hfid in the tree, or NULL.
 * The returned pointer is owned by the tree (valid for this packet). */
static field_info *
first_finfo(proto_tree *tree, int hfid)
{
	GPtrArray  *arr;
	field_info *fi = NULL;

	if (hfid < 0 || tree == NULL)
		return NULL;

	arr = proto_find_first_finfo(tree, hfid);
	if (arr) {
		if (arr->len > 0)
			fi = (field_info *)g_ptr_array_index(arr, 0);
		g_ptr_array_free(arr, TRUE);	/* frees the array, not the field_info */
	}
	return fi;
}

/* DHCP option-53 message type value -> count column. */
static int
type_to_col(uint32_t t)
{
	switch (t) {
	case 1:  return COL_DISCOVER;
	case 2:  return COL_OFFER;
	case 3:  return COL_REQUEST;
	case 4:  return COL_DECLINE;
	case 5:  return COL_ACK;
	case 6:  return COL_NAK;
	case 7:  return COL_RELEASE;
	case 8:  return COL_INFORM;
	default: return COL_OTHER;	/* 9..18 (lease query etc.) */
	}
}

static unsigned
get_uint(stat_tap_table *table, unsigned row, int col)
{
	stat_tap_table_item_type *cell = stat_tap_get_field_data(table, row, col);
	return cell->value.uint_value;
}

/* Recompute the DORA status string for a row. Status strings are static
 * literals; we g_strdup them so the free callback can treat every string
 * cell uniformly. */
static void
update_status(stat_tap_table *table, unsigned row)
{
	unsigned disc = get_uint(table, row, COL_DISCOVER);
	unsigned off  = get_uint(table, row, COL_OFFER);
	unsigned req  = get_uint(table, row, COL_REQUEST);
	unsigned ack  = get_uint(table, row, COL_ACK);
	unsigned nak  = get_uint(table, row, COL_NAK);
	const char *st;
	stat_tap_table_item_type *cell;

	if (disc && off && req && ack)
		st = "DORA complete";
	else if (!off && !ack && !nak)
		st = "No response";
	else
		st = "Incomplete";

	cell = stat_tap_get_field_data(table, row, COL_STATUS);
	g_free((void *)cell->value.string_value);
	cell->value.string_value = g_strdup(st);
	stat_tap_set_field_data(table, row, COL_STATUS, cell);
}

/* Create the table (called when the dialog is opened). */
static void
dhcp_conv_stat_init(stat_tap_table_ui *new_stat)
{
	int num_fields = array_length(dhcp_conv_fields);
	stat_tap_table *table;

	table = stat_tap_find_table(new_stat, TABLE_NAME);
	if (table) {
		if (new_stat->stat_tap_reset_table_cb)
			new_stat->stat_tap_reset_table_cb(table);
		return;
	}

	table = stat_tap_init_table(TABLE_NAME, num_fields, 0, NULL);
	stat_tap_add_table(new_stat, table);

	if (row_by_txid)
		g_hash_table_destroy(row_by_txid);
	row_by_txid = g_hash_table_new(g_direct_hash, g_direct_equal);
}

/* Create a fresh, zeroed row for a new transaction id and return its index. */
static unsigned
new_row(stat_tap_table *table, uint32_t txid)
{
	stat_tap_table_item_type items[N_COLS];
	unsigned row = table->num_elements;
	int i;

	memset(items, 0, sizeof(items));
	for (i = 0; i < N_COLS; i++)
		items[i].type = dhcp_conv_fields[i].type;

	items[COL_TXID].value.string_value   = g_strdup_printf("0x%08x", txid);
	items[COL_MAC].value.string_value    = g_strdup("");
	items[COL_REQIP].value.string_value  = g_strdup("");
	items[COL_STATUS].value.string_value = g_strdup("");
	/* uint columns already zeroed by memset */

	stat_tap_init_table_row(table, row, N_COLS, items);
	g_hash_table_insert(row_by_txid, GUINT_TO_POINTER(txid),
			    GUINT_TO_POINTER(row + 1));
	return row;
}

/* If a string cell is still empty, fill it from a tree field. */
static void
set_string_if_empty(stat_tap_table *table, unsigned row, int col,
		    packet_info *pinfo, field_info *fi)
{
	stat_tap_table_item_type *cell;
	char *repr;

	if (fi == NULL)
		return;

	cell = stat_tap_get_field_data(table, row, col);
	if (cell->value.string_value && cell->value.string_value[0] != '\0')
		return;	/* already set; mirror the Lua "store once" behaviour */

	repr = fvalue_to_string_repr(pinfo->pool, fi->value, FTREPR_DISPLAY,
				     fi->hfinfo->display);
	g_free((void *)cell->value.string_value);
	cell->value.string_value = g_strdup(repr ? repr : "");
	stat_tap_set_field_data(table, row, col, cell);
}

static tap_packet_status
dhcp_conv_stat_packet(void *tapdata, packet_info *pinfo, epan_dissect_t *edt,
		      const void *data _U_, tap_flags_t flags _U_)
{
	stat_data_t    *stat_data = (stat_data_t *)tapdata;
	stat_tap_table *table;
	field_info     *fi_txid, *fi_type;
	uint32_t        txid;
	unsigned        row;
	gpointer        slot;

	ensure_hfids();

	if (edt == NULL || edt->tree == NULL)
		return TAP_PACKET_DONT_REDRAW;

	/* The transaction id keys the row; without it we can't group. */
	fi_txid = first_finfo(edt->tree, hf_txid);
	if (fi_txid == NULL)
		return TAP_PACKET_DONT_REDRAW;
	txid = fvalue_get_uinteger(fi_txid->value);

	table = g_array_index(stat_data->stat_tap_data->tables, stat_tap_table *, 0);

	slot = g_hash_table_lookup(row_by_txid, GUINT_TO_POINTER(txid));
	if (slot)
		row = GPOINTER_TO_UINT(slot) - 1;
	else
		row = new_row(table, txid);

	/* Store HW address and requested IP the first time we see them. */
	set_string_if_empty(table, row, COL_MAC, pinfo,
			    first_finfo(edt->tree, hf_mac));
	set_string_if_empty(table, row, COL_REQIP, pinfo,
			    first_finfo(edt->tree, hf_reqip));

	/* Bump the count for this message type. */
	fi_type = first_finfo(edt->tree, hf_type);
	if (fi_type) {
		int col = type_to_col(fvalue_get_uinteger(fi_type->value));
		stat_tap_table_item_type *cell = stat_tap_get_field_data(table, row, col);
		cell->value.uint_value++;
		stat_tap_set_field_data(table, row, col, cell);
	}

	update_status(table, row);

	return TAP_PACKET_REDRAW;
}

/* Free every string cell and drop all rows (called on capture reload). */
static void
dhcp_conv_stat_reset(stat_tap_table *table)
{
	unsigned element, field_index;

	for (element = 0; element < table->num_elements; element++) {
		for (field_index = 0; field_index < table->num_fields; field_index++) {
			stat_tap_table_item_type *cell =
				stat_tap_get_field_data(table, element, field_index);
			if (cell->type == TABLE_ITEM_STRING) {
				g_free((void *)cell->value.string_value);
				cell->value.string_value = NULL;
			}
		}
		g_free(table->elements[element]);
	}
	g_free(table->elements);
	table->elements = NULL;
	table->num_elements = 0;

	if (row_by_txid)
		g_hash_table_remove_all(row_by_txid);
}

/* Free a single string cell (called when the dialog closes). */
static void
dhcp_conv_stat_free(stat_tap_table *table _U_, unsigned row _U_,
		    unsigned column _U_, stat_tap_table_item_type *field_data)
{
	if (field_data->type == TABLE_ITEM_STRING) {
		g_free((void *)field_data->value.string_value);
		field_data->value.string_value = NULL;
	}
}

static stat_tap_table_ui dhcp_conv_stat_table = {
	REGISTER_PACKET_STAT_GROUP_UNSORTED,
	"DHCP Transactions",			/* GUI title  */
	"dhcp",					/* tap name   */
	"dhcp,conv",				/* CLI -z name */
	dhcp_conv_stat_init,
	dhcp_conv_stat_packet,
	dhcp_conv_stat_reset,
	dhcp_conv_stat_free,
	NULL,					/* filter check */
	array_length(dhcp_conv_fields), dhcp_conv_fields,
	0, NULL,				/* no parameters */
	NULL,					/* tables (filled at runtime) */
	0					/* refcount */
};

/*
 * The four fields we need (txid, hw addr, requested ip, message type) are NOT
 * carried in the "dhcp" tap's data pointer (it only passes the message-type
 * string), so we must read them from the protocol tree. A stat-table dialog
 * registers its listener with flags == 0 and the tree is built non-visible, so
 * those fields would be "faked" (absent) unless something primes them.
 *
 * This always-on companion listener has a filter that references all four
 * fields. Because every tap listener's filter is used to prime the shared
 * epan_dissect_t before dissection (epan/tap.c), its mere presence forces the
 * protocol tree to be built and de-fakes exactly those fields for every retap,
 * including the one the stats dialog triggers. Its packet callback does nothing.
 */
static int dhcp_conv_primer;	/* unique tapdata handle */

static tap_packet_status
dhcp_conv_primer_packet(void *tapdata _U_, packet_info *pinfo _U_,
			epan_dissect_t *edt _U_, const void *data _U_,
			tap_flags_t flags _U_)
{
	return TAP_PACKET_DONT_REDRAW;
}

void register_tap_listener_dhcp_conversation(void);

void
register_tap_listener_dhcp_conversation(void)
{
	GString *error;

	register_stat_tap_table_ui(&dhcp_conv_stat_table);

	error = register_tap_listener("dhcp", &dhcp_conv_primer,
		"dhcp.id || dhcp.hw.mac_addr || "
		"dhcp.option.requested_ip_address || dhcp.option.dhcp",
		TL_REQUIRES_PROTO_TREE,
		NULL, dhcp_conv_primer_packet, NULL, NULL);

	if (error) {
		g_warning("dhcp-conversation: could not register field primer: %s",
			  error->str);
		g_string_free(error, TRUE);
	}
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 8
 * tab-width: 8
 * indent-tabs-mode: t
 * End:
 *
 * vi: set shiftwidth=8 tabstop=8 noexpandtab:
 * :indentSize=8:tabSize=8:noTabs=false:
 */

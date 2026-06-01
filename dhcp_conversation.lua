local dhcp_type = Field.new("dhcp.option.dhcp")
local dhcp_hw = Field.new("dhcp.hw.mac_addr")
local dhcp_req_ip = Field.new("dhcp.option.requested_ip_address")
local dhcp_txid = Field.new("dhcp.id")

local Lib = {}

-- DHCP message types indexed by their option value (1..18).
-- This doubles as the canonical column order for the output table.
local MSG_TYPES = {
	"DHCPDISCOVER",
	"DHCPOFFER",
	"DHCPREQUEST",
	"DHCPDECLINE",
	"DHCPACK",
	"DHCPNAK",
	"DHCPRELEASE",
	"DHCPINFORM",
	"DHCPFORCERENEW",
	"DHCPLEASEQUERY",
	"DHCPLEASEUNASSIGNED",
	"DHCPLEASEUNKNOWN",
	"DHCPLEASEACTIVE",
	"DHCPBULKLEASEQUERY",
	"DHCPLEASEQUERYDONE",
	"DHCPACTIVELEASEQUERY",
	"DHCPLEASEQUERYSTATUS",
	"DHCPTLS",
}

-- Pad a string to a fixed width. align == "r" right-aligns, otherwise left.
local function pad(s, width, align)
	s = tostring(s)
	local gap = width - #s
	if gap <= 0 then return s end
	if align == "r" then
		return string.rep(" ", gap) .. s
	end
	return s .. string.rep(" ", gap)
end

-- This program registers a menu that opens a window summarising every DHCP
-- transaction (by transaction id) as an aligned table.
local menuable_tap = function(args)

	local txids = {}
	-- Declare the window we will use
	tw = TextWindow.new("DHCP Counter")
	-- this is our tap
	tap = Listener.new();

	local function remove()
		-- this way we remove the listener that otherwise will remain running indefinitely
		tap:remove();
	end

	-- we tell the window to call the remove() function when closed
	tw:set_atclose(remove)

	-- this function will be called once for each packet
	function tap.packet(pinfo,tvb)
 		local txid_field = dhcp_txid()
		local dhcptype = dhcp_type()
		local dhcp_hw_field = dhcp_hw()
		local dhcp_req_ip_field = dhcp_req_ip()
		if txid_field and dhcptype then

			local txid = txid_field.label

			txids[txid] = txids[txid] or {}
			local bucket = txids[txid]
			-- if we have a hw address, we will store it
			if dhcp_hw_field and not bucket["HW"]  then
				bucket["HW"] = dhcp_hw_field.label
			end
			-- if we have a requested ip address, we will store it
			if dhcp_req_ip_field and not bucket["REQIP"] then
				bucket["REQIP"] = dhcp_req_ip_field.label
			end

			-- map the numeric type straight to its label via the lookup table
			local label = MSG_TYPES[dhcptype.value] or "ERROR_PARSED"
			bucket[label] = (bucket[label] or 0) + 1
		end
	end


	-- this function will be called whenever a reset is needed
	-- e.g. when reloading the capture file
	tap.reset = function()
		tw:clear()
        txids = {}
	end

	-- decide whether a transaction passes the current menu filter
	local function passes(d)
		if args == "FullDora" then
			return d["DHCPDISCOVER"] and d["DHCPOFFER"] and d["DHCPREQUEST"] and d["DHCPACK"]
		elseif args == "MissingDora" then
			return not (d["DHCPDISCOVER"] and d["DHCPOFFER"] and d["DHCPREQUEST"] and d["DHCPACK"])
		elseif args == "NoResponse" then
			return not (d["DHCPOFFER"] or d["DHCPACK"] or d["DHCPNAK"])
		end
		-- "DisplayAll" and the default case show everything
		return true
	end

	-- this function will be called once every few seconds to update our window
	function tap.draw(t)
		-- gather the transactions that pass the filter
		local rows = {}
		for txid, d in pairs(txids) do
			if passes(d) then
				rows[#rows + 1] = { txid = txid, data = d }
			end
		end

		-- work out which message-type columns actually have data, so we
		-- don't render 18 mostly-empty columns
		local active = {}
		for _, name in ipairs(MSG_TYPES) do
			for _, row in ipairs(rows) do
				if (row.data[name] or 0) > 0 then
					active[#active + 1] = name
					break
				end
			end
		end

		-- build the full column list: fixed text columns, then active counts.
		-- counts use a shortened header (drop the leading "DHCP").
		local columns = {
			{ key = "txid",  header = "TXID",   align = "l" },
			{ key = "HW",    header = "HWADDR", align = "l" },
			{ key = "REQIP", header = "REQIP",  align = "l" },
		}
		for _, name in ipairs(active) do
			columns[#columns + 1] = { key = name, header = name:gsub("^DHCP", ""), align = "r" }
		end

		-- turn each row into a list of cell strings
		local function cell(row, col)
			if col.key == "txid" then return row.txid end
			if col.key == "HW" or col.key == "REQIP" then return row.data[col.key] or "" end
			return tostring(row.data[col.key] or 0)
		end

		-- compute the width of every column (header vs widest cell)
		local widths = {}
		for i, col in ipairs(columns) do
			widths[i] = #col.header
			for _, row in ipairs(rows) do
				local len = #cell(row, col)
				if len > widths[i] then widths[i] = len end
			end
		end

		-- render
		tw:clear()

		local headerParts, sepParts = {}, {}
		for i, col in ipairs(columns) do
			headerParts[i] = pad(col.header, widths[i], col.align)
			sepParts[i] = string.rep("-", widths[i])
		end
		tw:append(table.concat(headerParts, "  ") .. "\n")
		tw:append(table.concat(sepParts, "  ") .. "\n")

		for _, row in ipairs(rows) do
			local parts = {}
			for i, col in ipairs(columns) do
				parts[i] = pad(cell(row, col), widths[i], col.align)
			end
			tw:append(table.concat(parts, "  ") .. "\n")
		end

		if #rows == 0 then
			tw:append("(no matching transactions)\n")
		else
			tw:append(string.format("\n%d transaction(s)\n", #rows))
		end
	end
end

local function DisplayAll()
	menuable_tap("DisplayAll")
	retap_packets()
end
local function FullDora()
	menuable_tap("FullDora")
	retap_packets()
end
local function MissingDora()
	menuable_tap("MissingDora")
	retap_packets()
end
local function NoResponse()
	menuable_tap("NoResponse")
	retap_packets()
end
register_menu("DHCP/All transactions", DisplayAll, MENU_TOOLS_UNSORTED)
register_menu("DHCP/Completed DORA", FullDora, MENU_TOOLS_UNSORTED)
register_menu("DHCP/Missing DORA", MissingDora, MENU_TOOLS_UNSORTED)
register_menu("DHCP/No Offer, Ack or Nak", NoResponse, MENU_TOOLS_UNSORTED)

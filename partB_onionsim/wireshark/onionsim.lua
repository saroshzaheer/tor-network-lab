-- OnionSim cell dissector for Wireshark / tshark.
-- Install: copy to ~/.local/lib/wireshark/plugins/  (or: wireshark -X lua_script:onionsim.lua capture.pcap)
-- Decodes the 512-byte cells on every OnionSim relay port:
--   R1-R60  : TCP 8001-8060      Exit1-2 : 8009-8010      Exit3-12 : 8103-8112
-- RELAY payloads stay encrypted here (onion layers); the War Room "Packet Walk" decrypts them with the
-- relays' lab key log. CREATE / CREATED / DESTROY fields are cleartext and fully decoded.
local onionsim = Proto("ONIONSIM", "OnionSim Cell")

local CELL_LEN = 512
local CMDS = { [1] = "CREATE", [2] = "CREATED", [3] = "RELAY", [4] = "DESTROY" }
local DESTROY = { [0] = "NONE", [1] = "PROTOCOL", [2] = "TAMPER", [3] = "FINISHED", [4] = "CHANNEL_CLOSED",
                  [5] = "REQUESTED" }

local f = onionsim.fields
f.circ_id = ProtoField.uint32("onionsim.circ_id", "Circuit ID", base.HEX)
f.cmd     = ProtoField.uint8("onionsim.cmd", "Command", base.DEC, CMDS)
f.ntor_x  = ProtoField.bytes("onionsim.ntor.x", "ntor client ephemeral X (X25519)")
f.node_id = ProtoField.bytes("onionsim.ntor.node_id", "Target node ID")
f.ntor_y  = ProtoField.bytes("onionsim.ntor.y", "ntor relay ephemeral Y (X25519)")
f.auth    = ProtoField.bytes("onionsim.ntor.auth", "ntor AUTH (HMAC-SHA256)")
f.reason  = ProtoField.uint8("onionsim.destroy.reason", "Destroy reason", base.DEC, DESTROY)
f.payload = ProtoField.bytes("onionsim.payload", "Onion-encrypted relay payload (507 bytes)")
f.pad     = ProtoField.bytes("onionsim.padding", "Padding")

local function get_cell_len(buffer, pinfo, offset)
  return CELL_LEN
end

local function dissect_cell(buffer, pinfo, tree)
  if buffer:len() < CELL_LEN then return 0 end
  local circ_id = buffer(0, 4):uint()
  local cmd = buffer(4, 1):uint()
  local name = CMDS[cmd] or ("UNKNOWN(" .. cmd .. ")")
  pinfo.cols.protocol = "OnionSim"
  local info = string.format("%s circ=0x%08x", name, circ_id)
  local prev = tostring(pinfo.cols.info)
  if prev:find("circ=", 1, true) then pinfo.cols.info:append(" | " .. info) else pinfo.cols.info = info end
  local t = tree:add(onionsim, buffer(0, CELL_LEN), "OnionSim Cell: " .. name)
  t:add(f.circ_id, buffer(0, 4))
  t:add(f.cmd, buffer(4, 1))
  if cmd == 1 then
    t:add(f.ntor_x, buffer(5, 32)); t:add(f.node_id, buffer(37, 20)); t:add(f.pad, buffer(57, 455))
  elseif cmd == 2 then
    t:add(f.ntor_y, buffer(5, 32)); t:add(f.auth, buffer(37, 32)); t:add(f.pad, buffer(69, 443))
  elseif cmd == 4 then
    t:add(f.reason, buffer(5, 1))
  else
    t:add(f.payload, buffer(5, 507))
  end
  return CELL_LEN
end

function onionsim.dissector(buffer, pinfo, tree)
  dissect_tcp_pdus(buffer, tree, CELL_LEN, get_cell_len, dissect_cell, true)
  return buffer:len()
end

local tcp_ports = DissectorTable.get("tcp.port")
for port = 8001, 8060 do tcp_ports:add(port, onionsim) end
for port = 8103, 8112 do tcp_ports:add(port, onionsim) end

-- Dolos's own version of a script that nmap also has. Nmap's stops at the greeting of rsync 3.2
-- and later, which names checksums after the version ("@RSYNCD: 32.0 md5 md4").
-- It asks for the list of modules, as `rsync host::` does, and nothing else: it opens no module,
-- sends no name or password and fetches no file.

local match = require "match"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local table = require "table"

description = [[Lists the modules an rsync daemon shows to anyone.]]
author = "Security Assist"
license = "Apache-2.0"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service(873, "rsync", "tcp")

local MAX_LINES = 500   -- a daemon that never stops talking does not hold up the run

action = function(host, port)
  local socket = nmap.new_socket()
  socket:set_timeout(5000)
  if not socket:connect(host, port) then return nil end

  local function line()
    local ok, data = socket:receive_buf(match.pattern_limit("\n", 2048), false)
    return ok and data or nil
  end

  local greeting = line()
  if not (greeting and greeting:match("^@RSYNCD: %d+")) then
    socket:close()
    return nil
  end
  -- An old protocol version, which every daemon still speaks and which needs no checksum list.
  socket:send("@RSYNCD: 29\n#list\n")

  local modules = {}
  for _ = 1, MAX_LINES do
    local text = line()
    if not text or text:match("^@RSYNCD: EXIT") or text:match("^@ERROR") then break end
    -- A module is "name<spaces><tab>comment"; the welcome message comes first and has no tab.
    if text:match("^%S[^\t]*\t") then table.insert(modules, text) end
  end
  socket:close()
  if #modules > 0 then return stdnse.format_output(true, modules) end
end

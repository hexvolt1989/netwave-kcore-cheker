local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"

description = [[
Определяет веб-сервер Netwave IP Camera и проверяет доступность /proc/kcore (CVE-2018-17240).
Работает как для одиночных хостов, так и для диапазонов/CIDR — Nmap вызывает скрипт для каждого хоста.
]]

author = "DarkCat"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"vuln", "safe", "discovery"}

portrule = shortport.http

local MAX_BODY = 1024

action = function(host, port)
  local result = {}
  local netwave_detected = false
  local target = host.targetname or host.ip or "unknown"
  stdnse.debug(1, "Проверка %s:%s", target, port.number)


  local root_resp = http.get(host, port, "/", {
    timeout = 5000,
    max_body_size = MAX_BODY,
    header = { ["Host"] = host.ip }
  })

  if root_resp and root_resp.header then
    local server_header = root_resp.header["server"]
    if server_header and string.find(string.lower(server_header), "netwave") then
      netwave_detected = true
      table.insert(result, "Заголовок Server: " .. server_header)
    end
  end

  if not netwave_detected then
    local cgi_resp = http.get(host, port, "/get_status.cgi", {
      timeout = 5000,
      max_body_size = 4096,
      header = { ["Host"] = host.ip }
    })
    if cgi_resp and cgi_resp.status == 200 and cgi_resp.body then
      if string.find(cgi_resp.body, "var id=") and string.find(cgi_resp.body, "var sys_ver=") then
        netwave_detected = true
        table.insert(result, "Ответ get_status.cgi соответствует Netwave/Foscam-клону.")
      end
    end
  end

  if not netwave_detected then
    return nil
  end

  local kcore_path = "//proc/kcore"

  local kcore_resp = http.head(host, port, kcore_path, {
    timeout = 5000,
    header = { ["Host"] = host.ip }
  })

  if not kcore_resp or kcore_resp.status == 405 or kcore_resp.status == 501 then
    kcore_resp = http.get(host, port, kcore_path, {
      timeout = 5000,
      max_body_size = MAX_BODY,
      header = { ["Host"] = host.ip }
    })
  end

  if kcore_resp then
    if kcore_resp.status == 200 then
      local ctype = kcore_resp.header["content-type"] or "unknown"
      local clen = kcore_resp.header["content-length"] or "?"
      table.insert(result, string.format(
        "УЯЗВИМО: %s доступен (HTTP 200, Content-Type: %s, Content-Length: %s)",
        kcore_path, ctype, clen))
      table.insert(result, "Устройство подвержено CVE-2018-17240 (утечка памяти).")
    elseif kcore_resp.status == 404 or kcore_resp.status == 403 then
      table.insert(result, string.format("Путь %s недоступен (HTTP %d) — вероятно, защищено.",
        kcore_path, kcore_resp.status))
    else
      table.insert(result, string.format("Путь %s вернул статус %d.", kcore_path, kcore_resp.status))
    end
  else
    table.insert(result, "Не удалось проверить /proc/kcore (таймаут/ошибка).")
  end

  return stdnse.format_output(true, result)
end

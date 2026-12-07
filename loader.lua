-- dribtard-loader:v3
-- dribtard loader - paste into your executor. Do not edit.

local function __dribtardFail(msg)
    pcall(function()
        local Players = game:GetService("Players")
        local gui = Instance.new("ScreenGui")
        gui.Name = "dribtard_loader_error"
        gui.IgnoreGuiInset = true
        local cg = game:FindFirstChild("CoreGui")
        if cg then pcall(function() gui.Parent = cg end) end
        if not gui.Parent then
            local lp = Players.LocalPlayer
            if lp then pcall(function() gui.Parent = lp:WaitForChild("PlayerGui", 5) end) end
        end
        local box = Instance.new("Frame")
        box.Size = UDim2.fromOffset(430, 160)
        box.Position = UDim2.new(0.5, -215, 0.5, -80)
        box.BackgroundColor3 = Color3.fromRGB(18, 22, 28)
        box.BorderSizePixel = 0
        box.Parent = gui
        local label = Instance.new("TextLabel")
        label.BackgroundTransparency = 1
        label.Size = UDim2.new(1, -24, 1, -24)
        label.Position = UDim2.fromOffset(12, 12)
        label.Font = Enum.Font.Code
        label.TextSize = 12
        label.TextWrapped = true
        label.TextXAlignment = Enum.TextXAlignment.Left
        label.TextYAlignment = Enum.TextYAlignment.Top
        label.TextColor3 = Color3.fromRGB(255, 90, 61)
        label.Text = "dribtard loader error\n\n" .. tostring(msg)
        label.Parent = box
    end)
end

local __dribtardOk, __dribtardErr = xpcall(function()
--[==[
    dribtard loader (sealed)

    The script is never handed out as source. /script returns a ChaCha20-sealed
    blob whose key is derived from your licence key + executor HWID + this
    request's nonce, so a captured response cannot be replayed or re-hosted.

    This file is safe to give to customers as-is.
]==]

if _G.dribtard_loader then
    pcall(function()
        if _G._dribtard_loader_gui then _G._dribtard_loader_gui:Destroy() end
    end)
end
_G.dribtard_loader = true

-- Do not block forever if this runs before/after the game reports loaded.
local loadDeadline = os.clock() + 10
while not game:IsLoaded() and os.clock() < loadDeadline do
    task.wait(0.1)
end

local Players = game:GetService("Players")
local TweenService = game:GetService("TweenService")
local HttpService = game:GetService("HttpService")
local StarterGui = game:GetService("StarterGui")

-- LocalPlayer is nil in the menu; wait instead of indexing nil.
local LocalPlayer = Players.LocalPlayer
if not LocalPlayer then
    local playerDeadline = os.clock() + 10
    while not LocalPlayer and os.clock() < playerDeadline do
        task.wait(0.1)
        LocalPlayer = Players.LocalPlayer
    end
end

-- Script CDN (independent of dribble macro source). Redeploy script-server to update.
local SCRIPT_SERVER_URL = "https://dribtard-script-server.kasonjonesrios.workers.dev"
local LICENSE_FILE = "dribtard_license.key"

-- Must match script-server/seal.mjs.
local SEAL_PEPPER = "dribtard-seal-v1-9f2c4a7e5b1d8036"

local Seal = (function()
    -- dribtard seal core
    --
    -- Pure-Lua crypto used by the loader to open the sealed payload the script
    -- server returns. No executor-specific APIs: it only needs a bit library
    -- (bit on LuaJIT, bit32 on Luau/Lua 5.2+), both of which Roblox executors
    -- provide. Kept byte-for-byte compatible with script-server/seal.mjs.

    local Seal = {}

    local PEPPER = "dribtard-seal-v1-9f2c4a7e5b1d8036"
    Seal.PEPPER = PEPPER

    local unpack = unpack or table.unpack

    local bor, band, bxor, bnot, lshift, rshift, rol

    -- Roblox's _G is a shared table, not the global environment, so bit32 has to
    -- be looked up as a plain global first. Executors also vary in what they expose.
    local function pickBits()
        local getters = {
            function() return bit32 end,
            function() return bit end,
            function() return rawget(_G, "bit32") end,
            function() return rawget(_G, "bit") end,
            function()
                if type(getgenv) == "function" then return getgenv().bit32 end
            end,
            function()
                if type(getgenv) == "function" then return getgenv().bit end
            end,
            function()
                local ok, r = pcall(require, "bit")
                if ok then return r end
            end,
            function()
                local ok, r = pcall(require, "bit32")
                if ok then return r end
            end,
        }
        for _, get in ipairs(getters) do
            local ok, lib = pcall(get)
            if ok and type(lib) == "table" and lib.bxor and lib.lshift then
                return lib
            end
        end
        return nil
    end

    do
        local lib = pickBits()
        if not lib then
            error("dribtard: this executor exposes no bit library (bit/bit32)")
        end
        bor, band, bxor, bnot = lib.bor, lib.band, lib.bxor, lib.bnot
        lshift, rshift = lib.lshift, lib.rshift
        rol = lib.rol or lib.lrotate
        if not rol then
            rol = function(x, n)
                return bor(lshift(x, n), rshift(x, 32 - n))
            end
        end
    end

    local TWO32 = 4294967296

    local function u32(x)
        return x % TWO32
    end

    -- ---------------------------------------------------------------- SHA-256 --

    local K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    }

    local function rrot(x, n)
        return bor(rshift(x, n), lshift(x, 32 - n))
    end

    local function le32(s, off)
        local b1, b2, b3, b4 = string.byte(s, off + 1, off + 4)
        return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
    end

    -- SHA-256 block words are big-endian.
    local function be32read(s, off)
        local b1, b2, b3, b4 = string.byte(s, off + 1, off + 4)
        return b1 * 16777216 + b2 * 65536 + b3 * 256 + b4
    end

    local function be32(x)
        x = u32(x)
        return string.char(
            math.floor(x / 16777216) % 256,
            math.floor(x / 65536) % 256,
            math.floor(x / 256) % 256,
            x % 256
        )
    end

    local function sha256(msg)
        local len = #msg
        local bits = len * 8
        local pad = (55 - len) % 64
        local tail = "\128"
            .. string.rep("\0", pad)
            .. string.char(0, 0, 0, 0,
                math.floor(bits / 16777216) % 256,
                math.floor(bits / 65536) % 256,
                math.floor(bits / 256) % 256,
                bits % 256)
        local data = msg .. tail

        local h0, h1, h2, h3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
        local h4, h5, h6, h7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

        for i = 0, #data - 1, 64 do
            local w = {}
            for j = 1, 16 do
                w[j] = be32read(data, i + (j - 1) * 4)
            end
            for j = 17, 64 do
                local a15, a2 = w[j - 15], w[j - 2]
                local s0 = bxor(bxor(rrot(a15, 7), rrot(a15, 18)), rshift(a15, 3))
                local s1 = bxor(bxor(rrot(a2, 17), rrot(a2, 19)), rshift(a2, 10))
                w[j] = u32(w[j - 16] + s0 + w[j - 7] + s1)
            end

            local a, b, c, d = h0, h1, h2, h3
            local e, f, g, h = h4, h5, h6, h7

            for j = 1, 64 do
                local S1 = bxor(bxor(rrot(e, 6), rrot(e, 11)), rrot(e, 25))
                local ch = bxor(band(e, f), band(bnot(e), g))
                local t1 = u32(h + S1 + ch + K[j] + w[j])
                local S0 = bxor(bxor(rrot(a, 2), rrot(a, 13)), rrot(a, 22))
                local maj = bxor(bxor(band(a, b), band(a, c)), band(b, c))
                local t2 = u32(S0 + maj)

                h = g
                g = f
                f = e
                e = u32(d + t1)
                d = c
                c = b
                b = a
                a = u32(t1 + t2)
            end

            h0 = u32(h0 + a)
            h1 = u32(h1 + b)
            h2 = u32(h2 + c)
            h3 = u32(h3 + d)
            h4 = u32(h4 + e)
            h5 = u32(h5 + f)
            h6 = u32(h6 + g)
            h7 = u32(h7 + h)
        end

        return be32(h0) .. be32(h1) .. be32(h2) .. be32(h3)
            .. be32(h4) .. be32(h5) .. be32(h6) .. be32(h7)
    end

    Seal.sha256 = sha256

    function Seal.sha256Hex(s)
        return (sha256(s):gsub(".", function(c)
            return string.format("%02x", string.byte(c))
        end))
    end

    -- --------------------------------------------------------------- ChaCha20 --

    local function qr(x, a, b, c, d)
        x[a] = u32(x[a] + x[b]); x[d] = rol(bxor(x[d], x[a]), 16)
        x[c] = u32(x[c] + x[d]); x[b] = rol(bxor(x[b], x[c]), 12)
        x[a] = u32(x[a] + x[b]); x[d] = rol(bxor(x[d], x[a]), 8)
        x[c] = u32(x[c] + x[d]); x[b] = rol(bxor(x[b], x[c]), 7)
    end

    -- IETF ChaCha20 (32-byte key, 12-byte nonce), counter starts at 1.
    local function chacha20_xor(key, nonce, data)
        local st = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }
        for i = 0, 7 do
            st[5 + i] = le32(key, i * 4)
        end
        for i = 0, 2 do
            st[14 + i] = le32(nonce, i * 4)
        end

        local n = #data
        local parts = {}
        local counter = 1

        for off = 0, n - 1, 64 do
            st[13] = counter
            counter = counter + 1

            local x = {
                st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8],
                st[9], st[10], st[11], st[12], st[13], st[14], st[15], st[16],
            }

            for _ = 1, 10 do
                qr(x, 1, 5, 9, 13)
                qr(x, 2, 6, 10, 14)
                qr(x, 3, 7, 11, 15)
                qr(x, 4, 8, 12, 16)
                qr(x, 1, 6, 11, 16)
                qr(x, 2, 7, 12, 13)
                qr(x, 3, 8, 9, 14)
                qr(x, 4, 5, 10, 15)
            end

            local bytes = {}
            for b = 0, math.min(63, n - 1 - off) do
                local slot = math.floor(b / 4) + 1
                local word = u32(x[slot] + st[slot])
                local byte = band(rshift(word, (b % 4) * 8), 0xff)
                bytes[#bytes + 1] = string.char(bxor(byte, string.byte(data, off + b + 1)))
            end
            parts[#parts + 1] = table.concat(bytes)
        end

        return table.concat(parts)
    end

    Seal.chacha20 = chacha20_xor

    -- ---------------------------------------------------------------- base64 --

    local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    local function b64decode(s)
        s = tostring(s or ""):gsub("[^%w%+/=]", "")
        local out = {}
        local buf, bits = 0, 0
        for i = 1, #s do
            local c = string.sub(s, i, i)
            if c == "=" then
                break
            end
            local v = string.find(B64, c, 1, true)
            if v then
                buf = buf * 64 + (v - 1)
                bits = bits + 6
                if bits >= 8 then
                    bits = bits - 8
                    out[#out + 1] = string.char(math.floor(buf / 2 ^ bits) % 256)
                    buf = buf % 2 ^ bits
                end
            end
        end
        return table.concat(out)
    end

    Seal.b64decode = b64decode

    -- ------------------------------------------------------------------ seal --

    function Seal.normalizeKey(key)
        return tostring(key or ""):gsub("%s+", ""):upper()
    end

    function Seal.material(key, hwid, nonce, pepper)
        return Seal.normalizeKey(key)
            .. "|" .. tostring(hwid or "")
            .. "|" .. tostring(nonce or "")
            .. "|" .. tostring(pepper or PEPPER)
    end

    local SEAL_HEADER = "--!dribtard:sealed|"
    Seal.SEAL_HEADER = SEAL_HEADER

    -- Opens a sealed payload. Returns the Lua source, or nil + reason. A wrong key
    -- or a different machine decrypts to noise, which fails the header check.
    function Seal.open(dataB64, key, hwid, nonce, pepper)
        if type(dataB64) ~= "string" or #dataB64 < 16 then
            return nil, "empty_payload"
        end
        local material = Seal.material(key, hwid, nonce, pepper)
        local keyBytes = sha256(material)
        local nonce12 = string.sub(sha256("n|" .. material), 1, 12)
        local ok, out = pcall(chacha20_xor, keyBytes, nonce12, b64decode(dataB64))
        if not ok or type(out) ~= "string" or #out == 0 then
            return nil, "decrypt_failed"
        end
        if string.sub(out, 1, #SEAL_HEADER) ~= SEAL_HEADER then
            return nil, "decrypt_failed"
        end
        local header = string.match(out, "^([^\n]*)") or ""
        local wm, build = string.match(header, "^%-%-!dribtard:sealed|([^|]*)|(.*)$")
        local source = string.sub(out, #header + 2)
        if #source < 32 then
            return nil, "empty_payload"
        end
        return source, nil, wm, build
    end

    return Seal
end)()

local loadChunk = loadstring or load

local Theme = {
    bg = Color3.fromRGB(10, 12, 14),
    panel = Color3.fromRGB(18, 22, 28),
    row = Color3.fromRGB(24, 29, 36),
    lime = Color3.fromRGB(184, 240, 0),
    text = Color3.fromRGB(232, 236, 240),
    muted = Color3.fromRGB(130, 140, 155),
    danger = Color3.fromRGB(255, 90, 61),
}

local function parentGui(gui)
    local cg = game:FindFirstChild("CoreGui")
    if cg then pcall(function() gui.Parent = cg end) end
    if not gui.Parent then
        local lp = LocalPlayer or Players.LocalPlayer
        if lp then
            pcall(function() gui.Parent = lp:WaitForChild("PlayerGui", 5) end)
        end
    end
    return gui.Parent ~= nil
end

local function corner(inst, r)
    local c = Instance.new("UICorner")
    c.CornerRadius = UDim.new(0, r or 4)
    c.Parent = inst
end

local function stroke(inst, color)
    local s = Instance.new("UIStroke")
    s.Color = color or Theme.lime
    s.Thickness = 1
    s.Parent = inst
end

local function pad(inst, l, t, r, b)
    local p = Instance.new("UIPadding")
    p.PaddingLeft = UDim.new(0, l or 0)
    p.PaddingTop = UDim.new(0, t or 0)
    p.PaddingRight = UDim.new(0, r or 0)
    p.PaddingBottom = UDim.new(0, b or 0)
    p.Parent = inst
end

local function ExecRequest(opts)
    local reqFn = (syn and syn.request)
        or (http and http.request)
        or http_request
        or request
    if not reqFn then return nil, "no_request" end
    local ok, res = pcall(reqFn, opts)
    if not ok or type(res) ~= "table" then return nil, "request_failed" end
    return res, nil
end

local function NormalizeKey(key)
    return tostring(key or ""):gsub("%s+", ""):upper()
end

-- License Worker only accepts hex HWIDs. Hash/encode executor ids so they pass.
local function ToLicenseHwid(raw)
    if type(raw) ~= "string" or raw == "" then return nil end
    if crypt and type(crypt.hash) == "function" then
        local ok, hashed = pcall(crypt.hash, raw, "sha256")
        if ok and type(hashed) == "string" then
            local hex = hashed:gsub("[^0-9a-fA-F]", ""):lower()
            if #hex >= 16 then return hex:sub(1, 128) end
        end
    end
    if raw:match("^[0-9a-fA-F]+$") and #raw <= 128 then
        return raw:lower()
    end
    local bytes = {}
    for i = 1, math.min(#raw, 64) do
        bytes[i] = string.format("%02x", string.byte(raw, i))
    end
    return table.concat(bytes)
end

local function GetExecutorHwid()
    local fns = {
        gethwid,
        get_hwid,
        gethwidstring,
        syn and syn.gethwid,
        syn and syn.get_hwid,
        fluxus and fluxus.gethwid,
    }
    for _, fn in ipairs(fns) do
        if type(fn) == "function" then
            local ok, value = pcall(fn)
            if ok and type(value) == "string" and #value > 0 then
                return ToLicenseHwid(value)
            end
        end
    end
    return nil
end

local function GenerateNonceHex()
    if crypt and type(crypt.generatekey) == "function" then
        local ok, key = pcall(crypt.generatekey)
        if ok and type(key) == "string" then
            local hex = key:gsub("[^0-9a-fA-F]", ""):lower()
            if #hex >= 32 then return hex:sub(1, 32) end
        end
    end
    local guid = HttpService:GenerateGUID(false):gsub("-", ""):lower()
    if #guid >= 32 then return guid:sub(1, 32) end
    local out = {}
    for i = 1, 32 do
        out[i] = string.format("%x", math.random(0, 15))
    end
    return table.concat(out)
end

local function LoadSavedKey()
    if not (isfile and readfile and isfile(LICENSE_FILE)) then return "" end
    local ok, raw = pcall(readfile, LICENSE_FILE)
    if not ok or type(raw) ~= "string" then return "" end
    return NormalizeKey(raw)
end

local function SaveKey(key)
    if writefile then
        pcall(writefile, LICENSE_FILE, NormalizeKey(key))
    end
end

local function ReasonText(reason)
    local map = {
        empty_key = "Enter your license key.",
        no_hwid = "Executor HWID unavailable.",
        no_request = "HTTP request API unavailable.",
        request_failed = "Could not reach script server.",
        network_error = "Could not reach script server.",
        rate_limited = "Rate limited - try again shortly.",
        bad_response = "Bad response from script server.",
        unknown_key = "Unknown key.",
        revoked = "Key revoked.",
        expired = "Key expired.",
        hwid_mismatch = "Key bound to another machine (/resethwid).",
        invalid = "License invalid.",
        forbidden = "Update required - download the current loader.",
        nonce_required = "Update required - download the current loader.",
        seal_failed = "Script server error - try again.",
        empty_payload = "Server returned an empty script.",
        decrypt_failed = "Could not open the script (wrong key or machine).",
        load_error = "Failed to load script payload.",
    }
    return map[reason] or ("Error: " .. tostring(reason))
end

-- Checks the licence without fetching the payload. Used by the session guard.
local function ValidateOnly(key, hwid)
    local res, err = ExecRequest({
        Url = SCRIPT_SERVER_URL .. "/validate",
        Method = "POST",
        Headers = { ["Content-Type"] = "application/json" },
        Body = HttpService:JSONEncode({
            key = NormalizeKey(key),
            hwid = hwid,
            nonce = GenerateNonceHex(),
        }),
    })
    if not res then return nil, err or "network_error" end
    local rawBody = res.Body or res.body or ""
    if type(rawBody) ~= "string" or rawBody == "" then return nil, "bad_response" end
    local okDecode, data = pcall(function()
        return HttpService:JSONDecode(rawBody)
    end)
    if not okDecode or type(data) ~= "table" then return nil, "bad_response" end
    if data.status == "valid" then return true, nil end
    return false, tostring(data.reason or "invalid")
end

-- Validate + download the sealed payload, then open it locally.
local function FetchPayload(key)
    local normalized = NormalizeKey(key)
    if normalized == "" then
        return nil, "empty_key"
    end
    local hwid = GetExecutorHwid()
    if not hwid then
        return nil, "no_hwid"
    end

    local nonce = GenerateNonceHex()
    local res, err = ExecRequest({
        Url = SCRIPT_SERVER_URL .. "/script",
        Method = "POST",
        Headers = { ["Content-Type"] = "application/json" },
        Body = HttpService:JSONEncode({
            key = normalized,
            hwid = hwid,
            nonce = nonce,
        }),
    })
    if not res then
        return nil, err or "network_error"
    end

    local code = res.StatusCode or res.Status or res.statusCode or 0
    local rawBody = res.Body or res.body or ""
    if code == 429 then
        return nil, "rate_limited"
    end
    if type(rawBody) ~= "string" or rawBody == "" then
        return nil, "bad_response"
    end

    local okDecode, data = pcall(function()
        return HttpService:JSONDecode(rawBody)
    end)
    if not okDecode or type(data) ~= "table" then
        return nil, "bad_response"
    end
    if data.status ~= "valid" then
        return nil, tostring(data.reason or "invalid")
    end
    if type(data.data) ~= "string" or #data.data < 32 then
        return nil, "empty_payload"
    end

    local source, openReason = Seal.open(data.data, normalized, hwid, nonce, SEAL_PEPPER)
    if not source then
        return nil, openReason or "decrypt_failed"
    end

    return source, nil, normalized, hwid
end

local function RunPayload(source)
    local chunk, _ = loadChunk(source)
    if not chunk then
        return false, "load_error"
    end
    local ok, runtimeErr = pcall(chunk)
    if not ok then
        warn("[dribtard loader] payload error: ", runtimeErr)
        return false, "load_error"
    end
    return true, nil
end

-- After a successful load the loader keeps checking the licence. A shared key
-- that gets revoked takes the running script down with it.
local function StartSessionGuard(key, hwid)
    task.spawn(function()
        while true do
            task.wait(600)
            local ok, reason = ValidateOnly(key, hwid)
            if ok == false and (reason == "revoked" or reason == "expired"
                or reason == "hwid_mismatch" or reason == "unknown_key") then
                pcall(function()
                    if _G._dribtard_window then _G._dribtard_window:Destroy() end
                end)
                _G.dribtard = nil
                _G.dribtard_loader = nil
                warn("[dribtard] licence check failed: " .. tostring(reason))
                pcall(function()
                    StarterGui:SetCore("SendNotification", {
                        Title = "dribtard",
                        Text = ReasonText(reason),
                        Duration = 10,
                    })
                end)
                break
            end
        end
    end)
end

local function TrySavedKey()
    local saved = LoadSavedKey()
    if saved == "" then return false end
    local source, reason, normalized, hwid = FetchPayload(saved)
    if not source then return false, reason end
    local ok = RunPayload(source)
    if ok then StartSessionGuard(normalized, hwid) end
    return ok
end

-- Silent unlock if saved key still works
do
    local ok = TrySavedKey()
    if ok then
        return
    end
end

local KeyGui = Instance.new("ScreenGui")
KeyGui.Name = "dribtard_loader"
KeyGui.ResetOnSpawn = false
KeyGui.IgnoreGuiInset = true
KeyGui.ZIndexBehavior = Enum.ZIndexBehavior.Global
parentGui(KeyGui)
_G._dribtard_loader_gui = KeyGui

local Bg = Instance.new("Frame")
Bg.Size = UDim2.fromScale(1, 1)
Bg.BackgroundColor3 = Theme.bg
Bg.BackgroundTransparency = 0.15
Bg.BorderSizePixel = 0
Bg.Parent = KeyGui

local Box = Instance.new("Frame")
Box.Size = UDim2.fromOffset(400, 248)
Box.Position = UDim2.new(0.5, -200, 0.5, -124)
Box.BackgroundColor3 = Theme.panel
Box.BorderSizePixel = 0
Box.Parent = Bg
corner(Box, 6)
stroke(Box, Theme.lime)

local accent = Instance.new("Frame")
accent.Size = UDim2.new(0, 4, 1, 0)
accent.BackgroundColor3 = Theme.lime
accent.BorderSizePixel = 0
accent.Parent = Box

local brand = Instance.new("TextLabel")
brand.BackgroundTransparency = 1
brand.Size = UDim2.new(1, -28, 0, 28)
brand.Position = UDim2.fromOffset(20, 18)
brand.Font = Enum.Font.GothamBlack
brand.TextSize = 22
brand.TextXAlignment = Enum.TextXAlignment.Left
brand.TextColor3 = Theme.lime
brand.Text = "dribtard"
brand.Parent = Box

local sub = Instance.new("TextLabel")
sub.BackgroundTransparency = 1
sub.Size = UDim2.new(1, -28, 0, 18)
sub.Position = UDim2.fromOffset(20, 46)
sub.Font = Enum.Font.Code
sub.TextSize = 13
sub.TextXAlignment = Enum.TextXAlignment.Left
sub.TextColor3 = Theme.muted
sub.Text = "SCRIPT LOADER  /  /genkeyscript"
sub.Parent = Box

local TextBox = Instance.new("TextBox")
TextBox.Size = UDim2.new(1, -40, 0, 40)
TextBox.Position = UDim2.fromOffset(20, 88)
TextBox.BackgroundColor3 = Theme.row
TextBox.BorderSizePixel = 0
TextBox.ClearTextOnFocus = false
TextBox.PlaceholderText = "XXXX-XXXX-XXXX-XXXX"
TextBox.Text = LoadSavedKey()
TextBox.TextColor3 = Theme.text
TextBox.PlaceholderColor3 = Theme.muted
TextBox.Font = Enum.Font.Code
TextBox.TextSize = 15
TextBox.Parent = Box
corner(TextBox, 4)
pad(TextBox, 12, 0, 12, 0)

local Status = Instance.new("TextLabel")
Status.BackgroundTransparency = 1
Status.Size = UDim2.new(1, -40, 0, 18)
Status.Position = UDim2.fromOffset(20, 134)
Status.Font = Enum.Font.Code
Status.TextSize = 12
Status.TextXAlignment = Enum.TextXAlignment.Left
Status.TextColor3 = Theme.muted
Status.Text = GetExecutorHwid() and "Enter a /genkeyscript license" or "No executor HWID"
Status.Parent = Box

local SubmitBtn = Instance.new("TextButton")
SubmitBtn.Size = UDim2.new(1, -40, 0, 40)
SubmitBtn.Position = UDim2.fromOffset(20, 168)
SubmitBtn.BackgroundColor3 = Theme.lime
SubmitBtn.BorderSizePixel = 0
SubmitBtn.Text = "UNLOCK"
SubmitBtn.TextColor3 = Theme.bg
SubmitBtn.Font = Enum.Font.GothamBlack
SubmitBtn.TextSize = 14
SubmitBtn.AutoButtonColor = false
SubmitBtn.Parent = Box
corner(SubmitBtn, 4)

local busy = false

local function finishOk()
    for _, child in ipairs(Box:GetChildren()) do
        if child ~= accent then child:Destroy() end
    end
    Box.Size = UDim2.fromOffset(360, 130)
    Box.Position = UDim2.new(0.5, -180, 0.5, -65)

    local okLabel = Instance.new("TextLabel")
    okLabel.BackgroundTransparency = 1
    okLabel.Size = UDim2.new(1, -24, 0, 36)
    okLabel.Position = UDim2.fromOffset(20, 40)
    okLabel.Font = Enum.Font.GothamBlack
    okLabel.TextSize = 20
    okLabel.TextXAlignment = Enum.TextXAlignment.Left
    okLabel.TextColor3 = Theme.lime
    okLabel.Text = "loading script..."
    okLabel.Parent = Box

    task.wait(0.35)
    TweenService:Create(Bg, TweenInfo.new(0.2), { BackgroundTransparency = 1 }):Play()
    task.wait(0.22)
    KeyGui:Destroy()
    if _G._dribtard_loader_gui == KeyGui then
        _G._dribtard_loader_gui = nil
    end
end

SubmitBtn.MouseButton1Click:Connect(function()
    if busy then return end
    busy = true
    SubmitBtn.Text = "CHECKING..."
    Status.TextColor3 = Theme.muted
    Status.Text = "Validating + decrypting..."

    task.spawn(function()
        local key = TextBox.Text
        local source, reason, normalized, hwid = FetchPayload(key)
        if not source then
            Status.TextColor3 = Theme.danger
            Status.Text = ReasonText(reason)
            SubmitBtn.Text = "UNLOCK"
            busy = false
            return
        end

        SaveKey(key)
        finishOk()
        local ok, runReason = RunPayload(source)
        if not ok then
            warn("[dribtard loader] ", ReasonText(runReason))
            return
        end
        StartSessionGuard(normalized, hwid)
    end)
end)
end, function(e)
    return tostring(e)
end)

if not __dribtardOk then
    __dribtardFail(__dribtardErr)
end

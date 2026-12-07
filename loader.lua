--[[
    dribtard public loader
    - Asks for a /genkeyscript license
    - Validates + fetches payload from dribtard-script-server
    - Obfuscate THIS file before distributing (Luraph / etc.)
    - Do not ship payload.lua to customers
]]

if _G.dribtard_loader then
    pcall(function()
        if _G._dribtard_loader_gui then _G._dribtard_loader_gui:Destroy() end
    end)
end
_G.dribtard_loader = true

print("[dribtard] loader start")

-- Do not block forever if this runs before/after the game reports loaded.
local loadDeadline = os.clock() + 30
while not game:IsLoaded() and os.clock() < loadDeadline do
    task.wait(0.1)
end

local Players = game:GetService("Players")
local TweenService = game:GetService("TweenService")
local HttpService = game:GetService("HttpService")

-- LocalPlayer is nil in the menu; wait instead of indexing nil.
local LocalPlayer = Players.LocalPlayer
if not LocalPlayer then
    local playerDeadline = os.clock() + 30
    while not LocalPlayer and os.clock() < playerDeadline do
        task.wait(0.1)
        LocalPlayer = Players.LocalPlayer
    end
end
if not LocalPlayer then
    warn("[dribtard] LocalPlayer unavailable - join a game first")
    return
end

-- Script CDN (independent of dribble macro source). Redeploy script-server to update.
local SCRIPT_SERVER_URL = "https://dribtard-script-server.kasonjonesrios.workers.dev"
local LICENSE_FILE = "dribtard_license.key"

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
    if not gui.Parent then gui.Parent = LocalPlayer:WaitForChild("PlayerGui") end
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
        rate_limited = "Rate limited — try again shortly.",
        bad_response = "Bad response from script server.",
        unknown_key = "Unknown key.",
        revoked = "Key revoked.",
        expired = "Key expired.",
        hwid_mismatch = "Key bound to another machine (/resethwid).",
        invalid = "License invalid.",
        empty_payload = "Server returned an empty script.",
        load_error = "Failed to load script payload.",
    }
    return map[reason] or ("Error: " .. tostring(reason))
end

-- Validate + download payload from script CDN (which re-checks /validate).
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
        Url = SCRIPT_SERVER_URL .. "/script?format=json",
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
    if type(data.source) ~= "string" or #data.source < 32 then
        return nil, "empty_payload"
    end
    return data.source, nil
end

local function RunPayload(source)
    local chunk, err = loadstring(source)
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

local function TrySavedKey()
    local saved = LoadSavedKey()
    if saved == "" then return false end
    local source, reason = FetchPayload(saved)
    if not source then return false, reason end
    local ok = RunPayload(source)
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
sub.Text = "SCRIPT LOADER  ·  /genkeyscript"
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
    Status.Text = "Validating + downloading..."

    task.spawn(function()
        local key = TextBox.Text
        local source, reason = FetchPayload(key)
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
        end
    end)
end)

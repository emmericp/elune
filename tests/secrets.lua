-- Secret value behaviour. Run: build/macos/bin/Release/lua5.1 tests/secrets.lua
-- luacheck: globals forceinsecure issecure secretwrap issecretvalue canaccessvalue
local failures, total = 0, 0

local function case(name, fn)
    total = total + 1
    debug.settaintmode("rw")
    local ok, err = securecall(pcall, fn)
    debug.settaintmode("rw")
    if not ok then
        failures = failures + 1
        print("FAIL " .. name .. ": " .. tostring(err))
    end
end

-- run fn tainted (as addon code would) and return pcall's results
local function tainted(fn, ...)
    local args = { n = select("#", ...), ... }
    return securecall(function()
        forceinsecure()
        return pcall(fn, unpack(args, 1, args.n))
    end)
end

local function expectError(pattern, fn, ...)
    local ok, err = tainted(fn, ...)
    assert(not ok, "expected an error matching '" .. pattern .. "'")
    assert(tostring(err):find(pattern), "unexpected error: " .. tostring(err))
end

-- Values returned by tainted code taint whatever reads them (as in game), so
-- stop read propagation afterwards to inspect them from a secure context.
local function expectOk(fn, ...)
    local ok, err = tainted(fn, ...)
    debug.settaintmode("w")
    debug.cleartaint()
    assert(ok, "unexpected error: " .. tostring(err))
    return err
end

print("taint mode:", debug.gettaintmode())

case("secretwrap marks values, type() is real", function()
    local s, n, b = secretwrap("x", 5, true)
    assert(issecretvalue(s) and issecretvalue(n) and issecretvalue(b))
    assert(not issecretvalue("x"))
    expectOk(function(v) assert(type(v) == "number") end, n)
end)

case("secure code operates on secrets; results stay secret", function()
    local n = secretwrap(5)
    local r = n + 1
    assert(r == 6 and issecretvalue(r))
    assert(issecretvalue(-n) and issecretvalue(n .. "") and issecretvalue(#secretwrap("abc")))
    assert(issecretvalue(tostring(n)) and issecretvalue(string.format("%d", n)))
    assert(issecretvalue(string.upper(secretwrap("a"))))
    assert(not issecretvalue(n == 5)) -- comparison result is a plain boolean (unconfirmed)
end)

case("tainted: arithmetic errors", function()
    expectError("perform arithmetic on local 'v' %(a secret number value, while execution tainted by", function(v) return v + 1 end, secretwrap(1))
    expectError("arithmetic", function(v) return -v end, secretwrap(1))
    expectError("arithmetic", function(v) return 2 * v end, secretwrap("3"))
end)

case("tainted: comparisons error", function()
    expectError("compare", function(v) return v == 1 end, secretwrap(1))
    expectError("compare", function(v) return v < 1 end, secretwrap(1))
    expectError("compare", function(v) return "a" <= v end, secretwrap("b"))
    -- comparing with nil is allowed (in game): types aren't secret
    assert(expectOk(function(v) return v ~= nil end, secretwrap("b")) == true)
end)

case("tainted: boolean tests", function()
    expectError("boolean test", function(v) if v then return 1 end end, secretwrap(true))
    expectError("negate", function(v) return not v end, secretwrap(false))
    expectError("boolean test", function(v) return v and 1 end, secretwrap(false))
    -- non-boolean secrets may be truth-tested
    assert(expectOk(function(v) return v and true end, secretwrap("x")) == true)
    expectOk(function(v) if not v then error("x") end end, secretwrap(0))
end)

case("tainted: length, index, call, keys", function()
    expectError("get length of", function(v) return #v end, secretwrap("abc"))
    expectError("index", function(v) return v.x end, secretwrap({}))
    expectError("indexed assignment on local", function(v) v.x = 1 end, secretwrap({}))
    expectError("index", function(v) return ("x"):rep(2), v:upper() end, secretwrap("abc"))
    expectError("call", function(v) return v() end, secretwrap(print))
    expectError("indexed assignment on a table that cannot be indexed with secret keys", function(v) local t = {}; t[v] = 1 end, secretwrap("k"))
    expectError("attempted to index a table that cannot be indexed with secret keys", function(v) local t = {}; return t[v] end, secretwrap("k"))
    expectError("cannot be indexed with secret keys", function(v) rawset({}, v, 1) end, secretwrap("k"))
    expectError("'for' limit must be a number", function(v) for _ = 1, v do end end, secretwrap(3))
end)

case("tainted: allowed operations", function()
    local r = expectOk(function(v, w)
        local t = { v } -- store as value
        t.x = w
        table.insert(t, v)
        local s = v .. "-" .. w .. 1 -- concatenation
        local f = string.format("%s/%s", v, w)
        local j = strjoin(",", v, w)
        assert(type(v) == "string" and select("#", v, w) == 2)
        return { s = s, f = f, j = j, t = t, ts = tostring(w) }
    end, secretwrap("a"), secretwrap(2))
    assert(r.s == "a-21" and issecretvalue(r.s))
    assert(r.f == "a/2" and issecretvalue(r.f))
    assert(r.j == "a,2" and issecretvalue(r.j))
    assert(issecretvalue(r.t[1]) and issecretvalue(r.t[2]) and issecretvalue(r.t.x))
    assert(r.ts == "2" and issecretvalue(r.ts))
end)

case("tainted: C functions refuse to convert secrets", function()
    expectError("string conversion on a secret string value %(execution tainted by", function(v) return string.upper(v) end, secretwrap("a"))
    expectError("numeric conversion", function(v) return math.floor(v) end, secretwrap(1.5))
    expectError("invalid value %(secret%) at index 1", function(v) return table.concat({ v }) end, secretwrap("a"))
    -- tonumber returns a plain nil; assert only truth-tests a non-boolean
    local r = expectOk(function(v) return { tonumber(v), assert(v) } end, secretwrap("1"))
    assert(r[1] == nil and issecretvalue(r[2]))
end)

case("tainted: C functions see secret tables as type 'secret'", function()
    expectError("bad argument #1 to 'rawget' %(table expected, got secret%)", function(v) return rawget(v, 1) end, secretwrap({ 1 }))
    expectError("table expected, got secret", function(v) for _ in pairs(v) do end end, secretwrap({}))
    expectError("table expected, got secret", function(v) table.insert(v, 1) end, secretwrap({}))
    expectError("attempt to get metatable of a secret table value %(execution tainted by", function(v) return getmetatable(v) end, secretwrap({}))
    expectError("attempt to perform boolean test on a secret boolean value", function(v) return assert(v) end, secretwrap(true))
    local r = expectOk(function(v) return { tostring(v), canaccesstable(v) } end, secretwrap({}))
    assert(issecretvalue(r[1]) and r[2] == false)
end)

case("query functions from tainted code", function()
    local r = expectOk(function(v)
        return { issecretvalue(v), canaccessvalue(v), canaccessvalue(1), canaccesssecrets(), hasanysecretvalues(1, v) }
    end, secretwrap(1))
    assert(r[1] == true and r[2] == false and r[3] == true and r[4] == false and r[5] == true)
    assert(canaccessvalue(secretwrap(1)) and canaccesssecrets())
end)

case("scrub", function()
    local a, b, c, d = scrubsecretvalues(secretwrap(1), 2, {}, nil)
    assert(a == nil and b == 2 and type(c) == "table" and d == nil)
    a, b, c = scrub(secretwrap(1), 2, {})
    assert(a == nil and b == 2 and c == nil)
    assert(secretunwrap == nil) -- documented, but nil for addons in game
    expectError("tainted", function(v) return debug.secretunwrap(v) end, secretwrap(1))
    local u = debug.secretunwrap(secretwrap(1))
    assert(not issecretvalue(u))
end)

case("secret keys from secure code make the table secret and forbidden", function()
    local t = {}
    t[secretwrap("k")] = 1
    assert(issecrettable(t))
    assert(issecretvalue(t[secretwrap("k")])) -- secure reads yield secrets
    local _, v = next(t)
    assert(issecretvalue(v))
    expectError("forbidden table", function(tt) return tt.x end, t)
    expectError("forbidden table", function(tt) tt.x = 1 end, t)
    expectError("forbidden table", function(tt) return #tt end, t)
    expectError("forbidden table", function(tt) for _ in pairs(tt) do end end, t)
    assert(expectOk(function(tt) return canaccesstable(tt) end, t) == false)
end)

case("debug.setsecretargs configures C functions", function()
    local f = string.upper
    debug.setsecretargs(f, "allowtainted")
    local r = expectOk(function(v) return f(v) end, secretwrap("a"))
    assert(r == "A" and issecretvalue(r))
    debug.setsecretargs(f, "notallowed")
    assert(not pcall(f, secretwrap("a")))
    debug.setsecretargs(f, "default")
end)

case("copies keep secrecy through upvalues, varargs and returns", function()
    local s = secretwrap(42)
    local function id(...) return ... end
    local up = s
    local function get() return up end
    assert(issecretvalue(id(s)) and issecretvalue(get()) and issecretvalue(select(1, s)))
    assert(issecretvalue(({ pcall(id, s) })[2]))
end)

print(string.format("%d/%d passed", total - failures, total))
os.exit(failures == 0 and 0 or 1)

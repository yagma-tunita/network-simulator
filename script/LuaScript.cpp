#include "LuaScript.hpp"
#include "../topo/CommandRunner.hpp"
#include "../engine/Engine.hpp"
#include "../topo/Topology.hpp"
#include "../device/Device.hpp"
#include "../device/EndDevice.hpp"
#include "../device/Switch.hpp"
#include "../device/Router.hpp"
#include "../device/Port.hpp"
#include "../core/Ipv4Subnet.hpp"
#include "../core/Mac.hpp"
#include <lua.hpp>
#include <iostream>
#include <fstream>
#include <string>
#include <exception>
#include <cstddef>
#include <cstdint>

namespace
{
    constexpr std::streamoff kMaxScriptBytes = 4 * 1024 * 1024;
    constexpr long long kInstructionBudget = 50000000;
    long long g_luaBudget = 0;

    void LuaBudgetHook(lua_State *L, lua_Debug *)
    {
        g_luaBudget -= 1000;
        if(g_luaBudget <= 0)
            (void)luaL_error(L, "lua script exceeded the instruction budget");
    }

    void OpenSafeLibs(lua_State *L)
    {
        luaL_requiref(L, LUA_GNAME, luaopen_base, 1);        lua_pop(L, 1);
        luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1);  lua_pop(L, 1);
        luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1);  lua_pop(L, 1);
        luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1);  lua_pop(L, 1);
        luaL_requiref(L, LUA_COLIBNAME, luaopen_coroutine, 1); lua_pop(L, 1);

        const char *blocked[] = { "dofile", "loadfile", "load", "require" };
        for(const char *name : blocked)
        {
            lua_pushnil(L);
            lua_setglobal(L, name);
        }
    }

    struct LuaCtx
    {
        CommandContext *cmd;
    };

    int L_exec(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *line = luaL_checkstring(L, 1);
        try
        {
            RunScriptLine(*ctx->cmd, line);
        }
        catch (const std::exception &e)
        {
            return luaL_error(L, "%s", e.what());
        }
        return 0;
    }

    int L_log(lua_State *L)
    {
        int n = lua_gettop(L);
        for (int i = 1; i <= n; i++)
        {
            std::size_t len = 0;
            const char *s = luaL_tolstring(L, i, &len);
            if (i > 1) std::cout << ' ';
            std::cout << s;
            lua_pop(L, 1);
        }
        std::cout << "\n";
        return 0;
    }

    bool ParsePortRef(const char *ref, std::string &device, std::size_t &idx)
    {
        std::string s = ref ? ref : "";
        std::size_t pos = s.rfind(':');
        if(pos == std::string::npos)
            return false;
        device = s.substr(0, pos);
        if(device.empty())
            return false;
        try
        {
            std::size_t used = 0;
            unsigned long value = std::stoul(s.substr(pos + 1), &used);
            if(used != s.size() - pos - 1)
                return false;
            idx = std::size_t(value);
        }
        catch(...)
        {
            return false;
        }
        return true;
    }

    bool ParseCidr(const std::string &s, Ipv4 &ip, uint8_t &prefix)
    {
        std::size_t pos = s.find('/');
        if(pos == std::string::npos)
            return false;
        try
        {
            ip = Ipv4(s.substr(0, pos));
            std::size_t used = 0;
            unsigned long p = std::stoul(s.substr(pos + 1), &used);
            if(used != s.size() - pos - 1 || p > 32)
                return false;
            prefix = uint8_t(p);
        }
        catch(...)
        {
            return false;
        }
        return true;
    }

    int L_topo_add_device(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *name = luaL_checkstring(L, 1);
        const char *kind = luaL_optstring(L, 2, "end");
        try
        {
            if(ctx->cmd->topo->devices.count(name))
                return luaL_error(L, "device '%s' already exists", name);
            if(std::string(kind) == "end")
                ctx->cmd->topo->AddEndDevice(name);
            else if(std::string(kind) == "switch")
                ctx->cmd->topo->AddSwitch(name);
            else if(std::string(kind) == "router")
                ctx->cmd->topo->AddRouter(name);
            else
                return luaL_error(L, "device kind must be end, switch, or router");
            lua_pushstring(L, name);
            return 1;
        }
        catch(const std::exception &e)
        {
            return luaL_error(L, "%s", e.what());
        }
    }

    int L_topo_add_port(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *device = luaL_checkstring(L, 1);
        const char *mac = luaL_checkstring(L, 2);
        try
        {
            Port *p;
            if(lua_gettop(L) >= 3 && !lua_isnil(L, 3))
            {
                Ipv4 ip;
                uint8_t prefix = 0;
                if(!ParseCidr(luaL_checkstring(L, 3), ip, prefix))
                    return luaL_error(L, "address must be ip/prefix");
                p = ctx->cmd->topo->AddPort(device, Mac(mac), ip, prefix);
            }
            else
                p = ctx->cmd->topo->AddPort(device, Mac(mac));
            std::size_t idx = 0;
            Device *dev = ctx->cmd->topo->FindDevice(device);
            for(std::size_t i = 0; i < dev->portList.size(); ++i)
                if(dev->portList[i] == p)
                {
                    idx = i;
                    break;
                }
            lua_pushinteger(L, lua_Integer(idx));
            return 1;
        }
        catch(const std::exception &e)
        {
            return luaL_error(L, "%s", e.what());
        }
    }

    int L_topo_connect(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        std::string da, db;
        std::size_t ia = 0, ib = 0;
        if(!ParsePortRef(luaL_checkstring(L, 1), da, ia) ||
           !ParsePortRef(luaL_checkstring(L, 2), db, ib))
            return luaL_error(L, "endpoints must be dev:port");
        lua_Integer delay = luaL_optinteger(L, 3, 1);
        if(delay < 0)
            return luaL_error(L, "delay must be non-negative");
        try
        {
            ctx->cmd->topo->Connect(da, ia, db, ib, uint64_t(delay));
        }
        catch(const std::exception &e)
        {
            return luaL_error(L, "%s", e.what());
        }
        return 0;
    }

    int L_topo_add_route(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *router = luaL_checkstring(L, 1);
        const char *dst = luaL_checkstring(L, 2);
        const char *next = luaL_checkstring(L, 3);
        try
        {
            ctx->cmd->topo->AddRoute(router, Ipv4Subnet(dst), Ipv4(next));
        }
        catch(const std::exception &e)
        {
            return luaL_error(L, "%s", e.what());
        }
        return 0;
    }

    int L_topo_devices(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        lua_newtable(L);
        lua_Integer i = 1;
        for(const auto &kv : ctx->cmd->topo->devices)
        {
            lua_pushstring(L, kv.first.c_str());
            lua_rawseti(L, -2, i++);
        }
        return 1;
    }

    int L_topo_device(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *name = luaL_checkstring(L, 1);
        Device *d = ctx->cmd->topo->FindDevice(name);
        if(!d)
        {
            lua_pushnil(L);
            return 1;
        }
        lua_newtable(L);
        lua_pushstring(L, name);
        lua_setfield(L, -2, "name");
        const char *kind = "end";
        if(dynamic_cast<Switch *>(d))
            kind = "switch";
        else if(dynamic_cast<Router *>(d))
            kind = "router";
        lua_pushstring(L, kind);
        lua_setfield(L, -2, "kind");

        lua_newtable(L);
        for(std::size_t i = 0; i < d->portList.size(); ++i)
        {
            Port *p = d->portList[i];
            lua_newtable(L);
            lua_pushinteger(L, lua_Integer(i));
            lua_setfield(L, -2, "index");
            lua_pushstring(L, p->mac.ToString().c_str());
            lua_setfield(L, -2, "mac");
            if(p->hasIp)
            {
                lua_pushstring(L, p->ip.ToString().c_str());
                lua_setfield(L, -2, "ip");
                lua_pushinteger(L, p->subnet.prefix);
                lua_setfield(L, -2, "prefix");
            }
            else
            {
                lua_pushnil(L);
                lua_setfield(L, -2, "ip");
            }
            if(p->hasIp6)
            {
                lua_pushstring(L, p->ip6.ToString().c_str());
                lua_setfield(L, -2, "ip6");
                lua_pushinteger(L, p->prefix6);
                lua_setfield(L, -2, "prefix6");
            }
            else
            {
                lua_pushnil(L);
                lua_setfield(L, -2, "ip6");
            }
            lua_pushinteger(L, p->vlan);
            lua_setfield(L, -2, "vlan");
            lua_pushboolean(L, p->tagged);
            lua_setfield(L, -2, "tagged");
            lua_rawseti(L, -2, lua_Integer(i + 1));
        }
        lua_setfield(L, -2, "ports");
        return 1;
    }

    int L_topo_routes(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *name = luaL_checkstring(L, 1);
        Router *r = dynamic_cast<Router *>(ctx->cmd->topo->FindDevice(name));
        if(!r)
            return luaL_error(L, "'%s' is not a router", name);
        lua_newtable(L);
        lua_Integer i = 1;
        for(const Route &rt : r->routeTable)
        {
            lua_newtable(L);
            lua_pushstring(L, rt.dst.ToString().c_str());
            lua_setfield(L, -2, "dst");
            lua_pushstring(L, rt.nextHop.ToString().c_str());
            lua_setfield(L, -2, "next");
            lua_pushboolean(L, rt.direct);
            lua_setfield(L, -2, "direct");
            lua_pushboolean(L, rt.dynamic);
            lua_setfield(L, -2, "dynamic");
            lua_pushboolean(L, rt.bgp);
            lua_setfield(L, -2, "bgp");
            lua_pushinteger(L, rt.metric);
            lua_setfield(L, -2, "metric");
            lua_rawseti(L, -2, i++);
        }
        return 1;
    }

    int L_topo_bgp(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        const char *name = luaL_checkstring(L, 1);
        Router *r = dynamic_cast<Router *>(ctx->cmd->topo->FindDevice(name));
        if(!r)
            return luaL_error(L, "'%s' is not a router", name);
        lua_newtable(L);
        lua_pushinteger(L, r->bgpLocalAs);
        lua_setfield(L, -2, "as");
        lua_pushstring(L, r->bgpRouterId.ToString().c_str());
        lua_setfield(L, -2, "id");
        lua_pushinteger(L, lua_Integer(r->bgpPaths.size()));
        lua_setfield(L, -2, "paths");
        lua_pushinteger(L, lua_Integer(r->bgpRib.size()));
        lua_setfield(L, -2, "rib");
        lua_newtable(L);
        lua_Integer i = 1;
        for(const BgpSelected &s : r->bgpRib)
        {
            lua_newtable(L);
            lua_pushstring(L, s.prefix.ToString().c_str());
            lua_setfield(L, -2, "prefix");
            lua_pushstring(L, s.nextHop.ToString().c_str());
            lua_setfield(L, -2, "next");
            lua_newtable(L);
            for(std::size_t j = 0; j < s.asPath.size(); ++j)
            {
                lua_pushinteger(L, s.asPath[j]);
                lua_rawseti(L, -2, lua_Integer(j + 1));
            }
            lua_setfield(L, -2, "aspath");
            lua_rawseti(L, -2, i++);
        }
        lua_setfield(L, -2, "selected");
        return 1;
    }

    int L_now(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        lua_pushinteger(L, lua_Integer(ctx->cmd->engine->Now()));
        return 1;
    }

    int L_run(lua_State *L)
    {
        auto *ctx = static_cast<LuaCtx *>(lua_touserdata(L, lua_upvalueindex(1)));
        if(lua_gettop(L) >= 1 && lua_isnumber(L, 1))
        {
            lua_Number sec = lua_tonumber(L, 1);
            if(sec < 0 || sec > 1e9)
                return luaL_error(L, "run duration out of range");
            ctx->cmd->engine->RunUntil(ctx->cmd->engine->Now() +
                                       uint64_t(sec));
        }
        else
            ctx->cmd->engine->Run();
        return 0;
    }
}

bool RunLuaFile(Engine &engine, Topology &topo, const std::string &path, std::string &err)
{
    CommandContext cmd;
    cmd.engine = &engine;
    cmd.topo = &topo;

    LuaCtx ctx;
    ctx.cmd = &cmd;

    lua_State *L = luaL_newstate();
    if (!L)
    {
        err = "cannot create lua state";
        return false;
    }
    OpenSafeLibs(L);
    g_luaBudget = kInstructionBudget;
    lua_sethook(L, LuaBudgetHook, LUA_MASKCOUNT, 1000);

    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_exec, 1);
    lua_setglobal(L, "exec");

    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_run, 1);
    lua_setglobal(L, "run");

    lua_pushcfunction(L, L_log);
    lua_setglobal(L, "log");

    lua_pushcfunction(L, L_log);
    lua_setglobal(L, "print");

    lua_newtable(L);
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_add_device, 1);
    lua_setfield(L, -2, "add_device");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_add_port, 1);
    lua_setfield(L, -2, "add_port");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_connect, 1);
    lua_setfield(L, -2, "connect");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_add_route, 1);
    lua_setfield(L, -2, "add_route");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_devices, 1);
    lua_setfield(L, -2, "devices");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_device, 1);
    lua_setfield(L, -2, "device");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_routes, 1);
    lua_setfield(L, -2, "routes");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_topo_bgp, 1);
    lua_setfield(L, -2, "bgp");
    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_now, 1);
    lua_setfield(L, -2, "now");
    lua_setglobal(L, "topo");

    lua_pushlightuserdata(L, &ctx);
    lua_pushcclosure(L, L_now, 1);
    lua_setglobal(L, "now");

    {
        std::ifstream probe(path, std::ios::binary | std::ios::ate);
        if(!probe)
        {
            err = "cannot open '" + path + "'";
            lua_close(L);
            return false;
        }
        std::streamoff size = probe.tellg();
        if(size < 0 || size > kMaxScriptBytes)
        {
            err = "lua script too large (limit 4 MiB)";
            lua_close(L);
            return false;
        }
    }

    if (luaL_loadfile(L, path.c_str()) != LUA_OK)
    {
        const char *m = lua_tostring(L, -1);
        err = m ? m : "load error";
        lua_close(L);
        return false;
    }

    if (lua_pcall(L, 0, 0, 0) != LUA_OK)
    {
        const char *m = lua_tostring(L, -1);
        err = m ? m : "runtime error";
        lua_close(L);
        return false;
    }

    lua_close(L);
    return true;
}

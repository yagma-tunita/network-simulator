#include "JsonConfig.hpp"
#include "ExperimentSpec.hpp"
#include "Topology.hpp"
#include "../device/Device.hpp"
#include "../device/EndDevice.hpp"
#include "../device/Switch.hpp"
#include "../device/Router.hpp"
#include "../device/Port.hpp"
#include "../link/Link.hpp"
#include <cstdint>
#include <fstream>
#include <sstream>
#include <map>
#include <string>
#include <vector>
#include <stdexcept>
#include <cctype>

namespace
{
    std::string Quote(const std::string &s)
    {
        std::string o = "\"";
        for(char c : s)
        {
            if(c == '"' || c == '\\') o += '\\';
            o += c;
        }
        o += "\"";
        return o;
    }

    const char *KindOf(const Device *d)
    {
        if(dynamic_cast<const Router *>(d)) return "router";
        if(dynamic_cast<const Switch *>(d)) return "switch";
        return "end";
    }

    const char *AclProtoName4(uint8_t proto)
    {
        if(proto == 1) return "icmp";
        if(proto == 6) return "tcp";
        if(proto == 17) return "udp";
        return "any";
    }

    const char *AclProtoName6(uint8_t proto)
    {
        if(proto == 58) return "icmpv6";
        if(proto == 6) return "tcp";
        if(proto == 17) return "udp";
        return "any";
    }

    struct JVal
    {
        enum Type : std::uint8_t { Null, Bool, Num, Str, Arr, Obj } type = Null;
        bool b = false;
        double num = 0;
        std::string str;
        std::vector<JVal> arr;
        std::vector<std::pair<std::string, JVal>> obj;

        const JVal *Get(const std::string &k) const
        {
            for(const auto &kv : obj) if(kv.first == k) return &kv.second;
            return nullptr;
        }
        std::string S(const std::string &k, const std::string &def = "") const
        {
            const JVal *v = Get(k);
            return (v && v->type == Str) ? v->str : def;
        }
        double N(const std::string &k, double def = 0) const
        {
            const JVal *v = Get(k);
            return (v && v->type == Num) ? v->num : def;
        }
        bool B(const std::string &k, bool def = false) const
        {
            const JVal *v = Get(k);
            return (v && v->type == Bool) ? v->b : def;
        }
    };

    struct Parser
    {
        const std::string &s;
        std::size_t i = 0;
        explicit Parser(const std::string &src) : s(src) {}

        void Ws()
        {
            while(i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        }

        JVal Parse()
        {
            Ws();
            JVal v = Value();
            Ws();
            if(i != s.size()) throw std::runtime_error("trailing characters in JSON");
            return v;
        }

        JVal Value()
        {
            Ws();
            if(i >= s.size()) throw std::runtime_error("unexpected end of JSON");
            char c = s[i];
            if(c == '{') return Object();
            if(c == '[') return Array();
            if(c == '"') { JVal v; v.type = JVal::Str; v.str = String(); return v; }
            if(c == 't' || c == 'f') return Bool();
            if(c == 'n') return Null();
            return Number();
        }

        JVal Object()
        {
            JVal v; v.type = JVal::Obj;
            ++i;
            Ws();
            if(i < s.size() && s[i] == '}') { ++i; return v; }
            while(true)
            {
                Ws();
                std::string key = String();
                Ws();
                if(i >= s.size() || s[i] != ':') throw std::runtime_error("expected ':'");
                ++i;
                JVal val = Value();
                v.obj.emplace_back(std::move(key), std::move(val));
                Ws();
                if(i < s.size() && s[i] == ',') { ++i; continue; }
                if(i < s.size() && s[i] == '}') { ++i; break; }
                throw std::runtime_error("expected ',' or '}'");
            }
            return v;
        }

        JVal Array()
        {
            JVal v; v.type = JVal::Arr;
            ++i;
            Ws();
            if(i < s.size() && s[i] == ']') { ++i; return v; }
            while(true)
            {
                v.arr.push_back(Value());
                Ws();
                if(i < s.size() && s[i] == ',') { ++i; continue; }
                if(i < s.size() && s[i] == ']') { ++i; break; }
                throw std::runtime_error("expected ',' or ']'");
            }
            return v;
        }

        std::string String()
        {
            if(i >= s.size() || s[i] != '"') throw std::runtime_error("expected string");
            ++i;
            std::string out;
            while(i < s.size())
            {
                char c = s[i++];
                if(c == '"') return out;
                if(c == '\\')
                {
                    if(i >= s.size()) break;
                    char e = s[i++];
                    switch(e)
                    {
                    case 'n': out += '\n'; break;
                    case 't': out += '\t'; break;
                    case 'r': out += '\r'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    default: out += e; break;
                    }
                }
                else
                {
                    out += c;
                }
            }
            throw std::runtime_error("unterminated string");
        }

        JVal Bool()
        {
            JVal v; v.type = JVal::Bool;
            if(s.compare(i, 4, "true") == 0) { v.b = true; i += 4; }
            else if(s.compare(i, 5, "false") == 0) { v.b = false; i += 5; }
            else throw std::runtime_error("bad literal");
            return v;
        }

        JVal Null()
        {
            if(s.compare(i, 4, "null") != 0) throw std::runtime_error("bad literal");
            i += 4;
            return JVal{};
        }

        JVal Number()
        {
            std::size_t start = i;
            if(i < s.size() && s[i] == '-') ++i;
            while(i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) ++i;
            if(i < s.size() && s[i] == '.')
            {
                ++i;
                while(i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) ++i;
            }
            if(i < s.size() && (s[i] == 'e' || s[i] == 'E'))
            {
                ++i;
                if(i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
                while(i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) ++i;
            }
            if(start == i) throw std::runtime_error("bad number");
            JVal v; v.type = JVal::Num;
            v.num = std::stod(s.substr(start, i - start));
            return v;
        }
    };

    std::string Int(double d)
    {
        return std::to_string(static_cast<long long>(d));
    }

    std::string BgpCommunityText(uint32_t c)
    {
        if(c == 0) return "internet";
        if(c == Router::kBgpNoExport) return "no-export";
        if(c == Router::kBgpNoAdvertise) return "no-advertise";
        if(c == Router::kBgpNoExportSubconfed) return "no-export-subconfed";
        return std::to_string(c >> 16) + ":" + std::to_string(c & 0xFFFF);
    }

    std::string BgpRouteTargetText(uint64_t v)
    {
        return std::to_string((v >> 32) & 0xFFFF) + ":" +
               std::to_string(v & 0xFFFFFFFFu);
    }

    struct JsonArray
    {
        std::ostream &out;
        bool first = true;
        explicit JsonArray(std::ostream &o) : out(o) {}
        std::ostream &Item()
        {
            if(!first)
                out << ",";
            first = false;
            return out;
        }
    };

    template <typename Fn>
    void ForEachJsonEntry(const JVal &root, const char *key, Fn fn)
    {
        const JVal *v = root.Get(key);
        if(!v || v->type != JVal::Arr)
            return;
        for(const auto &e : v->arr)
            fn(e);
    }
}

bool SaveTopologyJson(const Topology &topo, const std::string &path,
                      const LayoutMap &layout, std::string &err, bool redact)
{
    std::ofstream out(path);
    if(!out) { err = "cannot open '" + path + "'"; return false; }

    out << "{\n";

    out << "  \"devices\": [";
    bool first = true;
    for(const auto &kv : topo.devices)
    {
        const Device *d = kv.second.get();
        if(!first) out << ",";
        first = false;
        out << "{\"name\":" << Quote(kv.first) << ",\"kind\":" << Quote(KindOf(d)) << "}";
    }
    out << "],\n";

    out << "  \"ports\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Device *d = kv.second.get();
        for(std::size_t i = 0; i < d->portList.size(); ++i)
        {
            const Port *p = d->portList[i];
            if(!first) out << ",";
            first = false;
            out << "{\"device\":" << Quote(kv.first)
                << ",\"mac\":" << Quote(p->mac.ToString())
                << ",\"ip\":" << Quote(p->hasIp ? p->ip.ToString() : std::string())
                << ",\"prefix\":" << int(p->subnet.prefix)
                << ",\"ip6\":" << Quote(p->hasIp6 ? p->ip6.ToString() : std::string())
                << ",\"prefix6\":" << int(p->prefix6)
                << ",\"vlan\":" << p->vlan
                << ",\"tagged\":" << (p->tagged ? "true" : "false") << "}";
        }
    }
    out << "],\n";

    std::map<const Port *, std::pair<std::string, std::size_t>> pmap;
    for(const auto &kv : topo.devices)
    {
        const Device *d = kv.second.get();
        for(std::size_t i = 0; i < d->portList.size(); ++i)
            pmap[d->portList[i]] = { kv.first, i };
    }

    out << "  \"nat\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r || !r->natEnabled || !r->natInside || !r->natOutside)
            continue;
        auto in = pmap.find(r->natInside);
        auto outPort = pmap.find(r->natOutside);
        if(in == pmap.end() || outPort == pmap.end())
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"inside\":" << Quote(in->second.first + ":" +
                                      std::to_string(in->second.second))
            << ",\"outside\":" << Quote(outPort->second.first + ":" +
                                       std::to_string(outPort->second.second))
            << "}";
    }
    out << "],\n";

    out << "  \"natForwards\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const Router::NatForward &f : r->natForwards)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"proto\":" << Quote(f.proto == IpPacket::kTcp
                                            ? "tcp" : "udp")
                << ",\"public\":" << f.publicPort
                << ",\"inside-ip\":" << Quote(f.insideIp.ToString())
                << ",\"inside-port\":" << f.insidePort << "}";
        }
    }
    out << "],\n";

    out << "  \"span\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw || !sw->spanSource || !sw->spanDest)
            continue;
        auto src = pmap.find(sw->spanSource);
        auto dst = pmap.find(sw->spanDest);
        if(src == pmap.end() || dst == pmap.end())
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"switch\":" << Quote(kv.first)
            << ",\"src\":" << Quote(src->second.first + ":" +
                                   std::to_string(src->second.second))
            << ",\"dst\":" << Quote(dst->second.first + ":" +
                                   std::to_string(dst->second.second))
            << "}";
    }
    out << "],\n";

    out << "  \"lldp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        if(!kv.second->lldpEnabled)
            continue;
        if(!first) out << ",";
        first = false;
        out << Quote(kv.first);
    }
    out << "],\n";

    out << "  \"snmp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        if(!kv.second->snmpEnabled)
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"community\":" << Quote(kv.second->snmpCommunity)
            << ",\"name\":" << Quote(kv.second->snmpName)
            << ",\"contact\":" << Quote(kv.second->snmpContact)
            << ",\"location\":" << Quote(kv.second->snmpLocation);
        if(kv.second->snmpV3Enabled)
            out << ",\"v3user\":" << Quote(kv.second->snmpV3User)
                << ",\"v3auth\":" << Quote(kv.second->snmpV3Auth)
                << ",\"v3pass\":" << Quote(redact ? "REDACTED" : kv.second->snmpV3Pass)
                << ",\"v3priv\":" << (kv.second->snmpV3Priv ? "true" : "false");
        out << "}";
    }
    out << "],\n";

    out << "  \"ra\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const auto &ra : r->raEnabled)
        {
            if(!ra.second)
                continue;
            auto pit = pmap.find(ra.first);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << "}";
        }
    }
    out << "],\n";

    out << "  \"slaac\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Device *d = kv.second.get();
        for(Port *p : d->portList)
        {
            if(!p->slaac)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"device\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << "}";
        }
    }
    out << "],\n";

    out << "  \"ospfVlinks\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const auto &v : r->ospfVirtualLinks)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"area\":" << Quote(Ipv4(v.second).ToString())
                << ",\"id\":" << Quote(Ipv4(v.first).ToString()) << "}";
        }
    }
    out << "],\n";

    out << "  \"ospf6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"id\":" << Quote(Ipv4(r->ospf6RouterIdCfg).ToString())
            << ",\"enabled\":" << (r->ospf6Enabled ? "true" : "false")
            << ",\"default\":" << (r->ospf6DefaultOriginate ? "true" : "false")
            << ",\"defaultMetric\":" << r->ospf6DefaultMetric
            << ",\"defaultType2\":" << (r->ospf6DefaultType2 ? "true" : "false")
            << ",\"redistConnected\":" << (r->ospf6RedistConnected ? "true" : "false")
            << ",\"redistStatic\":" << (r->ospf6RedistStatic ? "true" : "false")
            << ",\"redistMetric\":" << r->ospf6RedistMetric
            << ",\"redistType2\":" << (r->ospf6RedistType2 ? "true" : "false")
            << "}";
    }
    out << "],\n";

    out << "  \"ospf6Ports\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(Port *p : r->portList)
        {
            bool areaSet = r->ospf6AreaCfg.count(p) != 0;
            bool costSet = r->ospf6CostCfg.count(p) != 0;
            bool passiveSet = r->ospf6PassiveCfg.count(p) != 0;
            if(!areaSet && !costSet && !passiveSet)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            uint32_t area = areaSet ? r->ospf6AreaCfg.at(p) : 0;
            uint32_t cost = costSet ? r->ospf6CostCfg.at(p) : 10;
            bool passive = passiveSet && r->ospf6PassiveCfg.at(p);
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"area\":" << Quote(Ipv4(area).ToString())
                << ",\"cost\":" << cost
                << ",\"passive\":" << (passive ? "true" : "false") << "}";
        }
    }
    out << "],\n";

    out << "  \"ospf6Areas\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const auto &a : r->ospf6StubAreas)
        {
            if(!a.second)
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"area\":" << Quote(Ipv4(a.first).ToString())
                << ",\"type\":\"stub\"}";
        }
        for(const auto &a : r->ospf6NssaAreas)
        {
            if(!a.second)
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"area\":" << Quote(Ipv4(a.first).ToString())
                << ",\"type\":\"nssa\"}";
        }
    }
    out << "],\n";

    out << "  \"ospf6Vlinks\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const auto &v : r->ospf6VirtualLinks)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"area\":" << Quote(Ipv4(v.second.first).ToString())
                << ",\"id\":" << Quote(Ipv4(v.first).ToString())
                << ",\"ip\":" << Quote(v.second.second.ToString()) << "}";
        }
    }
    out << "],\n";

    out << "  \"ospf6Auth\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const auto &av : r->ospf6AuthCfg)
        {
            auto pit = pmap.find(av.first);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"alg\":" << Quote(av.second.alg)
                << ",\"key\":" << Quote(redact ? "REDACTED" : av.second.key)
                << ",\"spi\":" << av.second.spi << "}";
        }
    }
    out << "],\n";

    out << "  \"ospf6Externals\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const Router::Ospf6External &e : r->ospf6Externals)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"prefix\":" << Quote(e.dst.ToString())
                << ",\"metric\":" << e.metric
                << ",\"type2\":" << (e.type2 ? "true" : "false") << "}";
        }
    }
    out << "],\n";

    out << "  \"vrrp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const VrrpGroup &g : r->vrrpGroups)
        {
            auto pit = pmap.find(g.port);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"vrid\":" << int(g.vrid)
                << ",\"vip\":" << Quote(g.vip.ToString())
                << ",\"priority\":" << int(g.priority) << "}";
        }
    }
    out << "],\n";

    out << "  \"vrrp6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        for(const Vrrp6Group &g : r->vrrp6Groups)
        {
            auto pit = pmap.find(g.port);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"vrid\":" << int(g.vrid)
                << ",\"vip\":" << Quote(g.vip.ToString())
                << ",\"priority\":" << int(g.priority) << "}";
        }
    }
    out << "],\n";

    out << "  \"lacp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw)
            continue;
        for(Port *p : sw->portList)
        {
            if(!p->lacp.member)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"switch\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"key\":" << p->lacp.key
                << ",\"mode\":" << Quote(p->lacp.active ? "active" : "passive")
                << "}";
        }
    }
    out << "],\n";

    out << "  \"dhcpSnooping\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw || (!sw->dhcpSnooping && !sw->arpInspection))
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"switch\":" << Quote(kv.first)
            << ",\"enabled\":" << (sw->dhcpSnooping ? "true" : "false")
            << ",\"arp\":" << (sw->arpInspection ? "true" : "false") << "}";
    }
    out << "],\n";

    out << "  \"dhcpTrust\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw)
            continue;
        for(const auto &t : sw->dhcpTrusted)
        {
            if(!t.second)
                continue;
            auto pit = pmap.find(t.first);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"switch\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << "}";
        }
    }
    out << "],\n";

    out << "  \"igmpSnooping\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw || !sw->igmpSnooping)
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"switch\":" << Quote(kv.first) << "}";
    }
    out << "],\n";

    out << "  \"igmpGroups\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const EndDevice *e = dynamic_cast<const EndDevice *>(kv.second.get());
        if(!e)
            continue;
        for(const Ipv4 &group : e->multicastGroups)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"device\":" << Quote(kv.first)
                << ",\"group\":" << Quote(group.ToString()) << "}";
        }
    }
    out << "],\n";

    out << "  \"portSecurity\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw)
            continue;
        for(Port *p : sw->portList)
        {
            if(!p->security.enabled)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"switch\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"max\":" << p->security.max
                << ",\"action\":" << Quote(p->security.shutdownAction
                                            ? "shutdown" : "drop") << "}";
        }
    }
    out << "],\n";

    out << "  \"stormControl\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw)
            continue;
        for(Port *p : sw->portList)
        {
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            std::string ref = pit->second.first + ":" +
                              std::to_string(pit->second.second);
            if(p->storm.broadcast.pps != 0)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"switch\":" << Quote(kv.first)
                    << ",\"port\":" << Quote(ref)
                    << ",\"kind\":\"broadcast\",\"pps\":"
                    << p->storm.broadcast.pps << "}";
            }
            if(p->storm.multicast.pps != 0)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"switch\":" << Quote(kv.first)
                    << ",\"port\":" << Quote(ref)
                    << ",\"kind\":\"multicast\",\"pps\":"
                    << p->storm.multicast.pps << "}";
            }
        }
    }
    out << "],\n";

    out << "  \"bgp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r)
            continue;
        bool any = r->bgpEnabled || r->bgpLocalAs != 0 ||
                   !(r->bgpRouterId == Ipv4::Any()) ||
                   !r->bgpNeighbors.empty() || !r->bgpNetworks.empty() ||
                   !r->bgp6Networks.empty() ||
                   !r->bgpLocalPrefIn.empty() || !r->bgpMedOut.empty() ||
                   !r->bgpExtCommunitiesOut.empty() || !r->bgpExtFilters.empty() ||
                   r->bgpReflector || !r->bgpRrClients.empty();
        if(!any)
            continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"enabled\":" << (r->bgpEnabled ? "true" : "false")
            << ",\"as\":" << r->bgpLocalAs
            << ",\"id\":" << Quote(r->bgpRouterId.ToString())
            << ",\"neighbors\":[";
        bool nf = true;
        for(const auto &n : r->bgpNeighbors)
        {
            if(!nf) out << ",";
            nf = false;
            out << "{\"ip\":" << Quote(n.first.ToString())
                << ",\"as\":" << n.second;
            auto shut = r->bgpShutdown.find(n.first);
            if(shut != r->bgpShutdown.end() && shut->second)
                out << ",\"shutdown\":true";
            out << "}";
        }
        out << "],\"networks\":[";
        bool nwf = true;
        for(const Ipv4Subnet &net : r->bgpNetworks)
        {
            if(!nwf) out << ",";
            nwf = false;
            out << Quote(net.ToString());
        }
        out << "],\"networks6\":[";
        nwf = true;
        for(const Ipv6Subnet &net : r->bgp6Networks)
        {
            if(!nwf) out << ",";
            nwf = false;
            out << Quote(net.ToString());
        }
        out << "],\"aggregates\":[";
        bool agf = true;
        for(const BgpAggregate &agg : r->bgpAggregates)
        {
            if(!agf) out << ",";
            agf = false;
            out << "{\"prefix\":" << Quote(agg.prefix.ToString())
                << ",\"summaryOnly\":" << (agg.summaryOnly ? "true" : "false")
                << "}";
        }
        out << "],\"localPref\":[";
        bool lf = true;
        for(const auto &p : r->bgpLocalPrefIn)
        {
            if(!lf) out << ",";
            lf = false;
            out << "{\"ip\":" << Quote(p.first.ToString())
                << ",\"value\":" << p.second << "}";
        }
        out << "],\"med\":[";
        bool mf = true;
        for(const auto &m : r->bgpMedOut)
        {
            if(!mf) out << ",";
            mf = false;
            out << "{\"prefix\":" << Quote(m.first.ToString())
                << ",\"value\":" << m.second << "}";
        }
        out << "],\"prepend\":[";
        bool pf = true;
        for(const auto &p : r->bgpPrependOut)
        {
            if(!pf) out << ",";
            pf = false;
            out << "{\"prefix\":" << Quote(p.first.ToString())
                << ",\"count\":" << int(p.second) << "}";
        }
        out << "],\"communities\":[";
        bool cf = true;
        for(const auto &ckv : r->bgpCommunitiesOut)
            for(uint32_t c : ckv.second)
            {
                if(!cf) out << ",";
                cf = false;
                out << "{\"prefix\":" << Quote(ckv.first.ToString())
                    << ",\"value\":" << Quote(BgpCommunityText(c)) << "}";
            }
        out << "],\"inFilters\":[";
        bool inf = true;
        for(const auto &fkv : r->bgpInFilters)
            for(const BgpFilter &f : fkv.second)
            {
                if(!inf) out << ",";
                inf = false;
                out << "{\"ip\":" << Quote(fkv.first.ToString())
                    << ",\"action\":" << Quote(f.permit ? "allow" : "deny")
                    << ",\"prefix\":" << Quote(f.prefix.ToString()) << "}";
            }
        out << "],\"outFilters\":[";
        bool outf = true;
        for(const auto &fkv : r->bgpOutFilters)
            for(const BgpFilter &f : fkv.second)
            {
                if(!outf) out << ",";
                outf = false;
                out << "{\"ip\":" << Quote(fkv.first.ToString())
                    << ",\"action\":" << Quote(f.permit ? "allow" : "deny")
                    << ",\"prefix\":" << Quote(f.prefix.ToString()) << "}";
            }
        out << "],\"asFilters\":[";
        bool asf = true;
        for(const auto &fkv : r->bgpInAsFilters)
            for(const BgpAsFilter &f : fkv.second)
            {
                if(!asf) out << ",";
                asf = false;
                out << "{\"ip\":" << Quote(fkv.first.ToString())
                    << ",\"action\":" << Quote(f.permit ? "allow" : "deny")
                    << ",\"asn\":" << f.asn << "}";
            }
        out << "],\"communityFilters\":[";
        bool cff = true;
        for(const auto &fkv : r->bgpCommunityFilters)
            for(const BgpCommunityFilter &f : fkv.second)
            {
                if(!cff) out << ",";
                cff = false;
                out << "{\"ip\":" << Quote(fkv.first.ToString())
                    << ",\"action\":" << Quote(f.permit ? "allow" : "deny")
                    << ",\"value\":" << Quote(BgpCommunityText(f.community)) << "}";
            }
        out << "],\"extCommunities\":[";
        bool xf = true;
        for(const auto &xkv : r->bgpExtCommunitiesOut)
            for(uint64_t v : xkv.second)
            {
                if(!xf) out << ",";
                xf = false;
                out << "{\"prefix\":" << Quote(xkv.first.ToString())
                    << ",\"value\":" << Quote(BgpRouteTargetText(v)) << "}";
            }
        out << "],\"extFilters\":[";
        bool xff = true;
        for(const auto &fkv : r->bgpExtFilters)
            for(const BgpExtFilter &f : fkv.second)
            {
                if(!xff) out << ",";
                xff = false;
                out << "{\"ip\":" << Quote(fkv.first.ToString())
                    << ",\"action\":" << Quote(f.permit ? "allow" : "deny")
                    << ",\"value\":" << Quote(BgpRouteTargetText(f.value))
                    << "}";
            }
        out << "],\"maxPrefix\":[";
        bool mpf = true;
        for(const auto &m : r->bgpMaxPrefix)
        {
            if(!mpf) out << ",";
            mpf = false;
            out << "{\"ip\":" << Quote(m.first.ToString())
                << ",\"max\":" << m.second << "}";
        }
        out << "],\"reflector\":" << (r->bgpReflector ? "true" : "false")
            << ",\"rrClients\":[";
        bool rrf = true;
        for(const auto &c : r->bgpRrClients)
        {
            if(!c.second) continue;
            if(!rrf) out << ",";
            rrf = false;
            out << Quote(c.first.ToString());
        }
        out << "]}";
    }
    out << "],\n";

    out << "  \"links\": [";
    first = true;
    for(const auto &lp : topo.links)
    {
        const Link *l = lp.get();
        auto a = pmap.find(l->A);
        auto b = pmap.find(l->B);
        if(a == pmap.end() || b == pmap.end()) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"a_device\":" << Quote(a->second.first)
            << ",\"a_port\":" << a->second.second
            << ",\"b_device\":" << Quote(b->second.first)
            << ",\"b_port\":" << b->second.second
            << ",\"delay\":" << l->delay
            << ",\"rate\":" << l->rateBps << "}";
    }
    out << "],\n";

    out << "  \"stp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw || !sw->stpEnabled) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"enabled\":true"
            << ",\"priority\":" << sw->stpBridgePriority
            << ",\"mode\":" << Quote(sw->rstp ? "rstp" : "stp") << "}";
    }
    out << "],\n";

    out << "  \"stpPorts\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
        if(!sw)
            continue;
        for(Port *p : sw->portList)
        {
            if(!p->stp.portFast && !p->stp.bpduGuard)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"switch\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"portfast\":" << (p->stp.portFast ? "true" : "false")
                << ",\"guard\":" << (p->stp.bpduGuard ? "true" : "false")
                << "}";
        }
    }
    out << "],\n";

    out << "  \"routes\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const Route &rt : r->routeTable)
        {
            if(rt.direct) continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"dst\":" << Quote(rt.dst.ToString())
                << ",\"next\":" << Quote(rt.nextHop.ToString()) << "}";
        }
    }
    out << "],\n";

    out << "  \"routes6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const Ipv6Route &rt : r->route6)
        {
            if(rt.direct) continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"dst\":" << Quote(rt.dst.ToString())
                << ",\"next\":" << Quote(rt.nextHop.ToString()) << "}";
        }
    }
    out << "],\n";

    out << "  \"pbr\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const PbrRule &rule : r->pbrRules)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"src\":" << Quote(rule.src.ToString())
                << ",\"dst\":" << Quote(rule.dst.ToString())
                << ",\"proto\":" << int(rule.proto)
                << ",\"next\":" << Quote(rule.nextHop.ToString()) << "}";
        }
    }
    out << "],\n";

    out << "  \"mroute\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &mv : r->mroutes)
        {
            auto inIt = pmap.find(mv.second.in);
            if(inIt == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"group\":" << Quote(mv.first.ToString())
                << ",\"in\":" << Quote(inIt->second.first + ":" +
                                       std::to_string(inIt->second.second))
                << ",\"out\":[";
            bool of = true;
            for(Port *p : mv.second.out)
            {
                auto pit = pmap.find(p);
                if(pit == pmap.end())
                    continue;
                if(!of) out << ",";
                of = false;
                out << Quote(pit->second.first + ":" +
                             std::to_string(pit->second.second));
            }
            out << "]}";
        }
    }
    out << "],\n";

    out << "  \"mroute6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &mv : r->mroutes6)
        {
            auto inIt = pmap.find(mv.second.in);
            if(inIt == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"group\":" << Quote(mv.first.ToString())
                << ",\"in\":" << Quote(inIt->second.first + ":" +
                                       std::to_string(inIt->second.second))
                << ",\"out\":[";
            bool of = true;
            for(Port *p : mv.second.out)
            {
                auto pit = pmap.find(p);
                if(pit == pmap.end())
                    continue;
                if(!of) out << ",";
                of = false;
                out << Quote(pit->second.first + ":" +
                             std::to_string(pit->second.second));
            }
            out << "]}";
        }
    }
    out << "],\n";

    out << "  \"pim\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r || !r->pimEnabled) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"rp\":" << Quote(r->pimRp.value == 0
                                   ? std::string("auto")
                                   : r->pimRp.ToString()) << "}";
    }
    out << "],\n";

    out << "  \"pimBsr\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r || !r->pimBsrCandidate) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"priority\":" << unsigned(r->pimBsrPriority) << "}";
    }
    out << "],\n";

    out << "  \"pimCrp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &a : r->pimLocalRp)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"rp\":" << Quote(a.rp.ToString())
                << ",\"priority\":" << unsigned(a.priority)
                << ",\"group\":" << Quote(a.group.ToString())
                << ",\"prefixLen\":" << unsigned(a.prefixLen) << "}";
        }
    }
    out << "],\n";

    out << "  \"pim6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r || !r->pim6Enabled) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"rp\":" << Quote(r->pim6Rp.IsAny()
                                   ? std::string("auto")
                                   : r->pim6Rp.ToString()) << "}";
    }
    out << "],\n";

    out << "  \"pim6Bsr\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r || !r->pim6BsrCandidate) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"router\":" << Quote(kv.first)
            << ",\"priority\":" << unsigned(r->pim6BsrPriority) << "}";
    }
    out << "],\n";

    out << "  \"pim6Crp\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &a : r->pim6LocalRp)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"rp\":" << Quote(a.rp.ToString())
                << ",\"priority\":" << unsigned(a.priority)
                << ",\"group\":" << Quote(a.group.ToString())
                << ",\"prefixLen\":" << unsigned(a.prefixLen) << "}";
        }
    }
    out << "],\n";

    out << "  \"vrfs\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &v : r->vrfStatic)
        {
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"name\":" << Quote(v.first) << "}";
        }
    }
    out << "],\n";

    out << "  \"vrfPorts\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &v : r->portVrf)
        {
            auto pit = pmap.find(v.first);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"name\":" << Quote(v.second) << "}";
        }
    }
    out << "],\n";

    out << "  \"vrfRoutes\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(const auto &v : r->vrfStatic)
            for(const Route &rt : v.second)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"router\":" << Quote(kv.first)
                    << ",\"vrf\":" << Quote(v.first)
                    << ",\"dst\":" << Quote(rt.dst.ToString())
                    << ",\"next\":" << Quote(rt.nextHop.ToString()) << "}";
            }
    }
    out << "],\n";

    out << "  \"qosMarks\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(Port *p : r->portList)
        {
            if(!p->qos.markSet)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"dscp\":" << int(p->qos.mark) << "}";
        }
    }
    out << "],\n";

    out << "  \"qosPolice\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(Port *p : r->portList)
        {
            if(p->qos.pps == 0)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"pps\":" << p->qos.pps << "}";
        }
    }
    out << "],\n";

    out << "  \"qosShape\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(Port *p : r->portList)
        {
            if(p->qos.shapePps == 0)
                continue;
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            if(!first) out << ",";
            first = false;
            out << "{\"router\":" << Quote(kv.first)
                << ",\"port\":" << Quote(pit->second.first + ":" +
                                         std::to_string(pit->second.second))
                << ",\"pps\":" << p->qos.shapePps << "}";
        }
    }
    out << "],\n";

    out << "  \"qosPriority\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(Port *p : r->portList)
        {
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            for(uint8_t d : p->qos.high)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"router\":" << Quote(kv.first)
                    << ",\"port\":" << Quote(pit->second.first + ":" +
                                             std::to_string(pit->second.second))
                    << ",\"dscp\":" << int(d) << "}";
            }
        }
    }
    out << "],\n";

    out << "  \"qosRemarks\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        for(Port *p : r->portList)
        {
            auto pit = pmap.find(p);
            if(pit == pmap.end())
                continue;
            for(const auto &rv : p->qos.remark)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"router\":" << Quote(kv.first)
                    << ",\"port\":" << Quote(pit->second.first + ":" +
                                             std::to_string(pit->second.second))
                    << ",\"from\":" << int(rv.first)
                    << ",\"to\":" << int(rv.second) << "}";
            }
        }
    }
    out << "],\n";

    out << "  \"gateways\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const EndDevice *e = dynamic_cast<const EndDevice *>(kv.second.get());
        if(!e || !e->hasGateway) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"ip\":" << Quote(e->gateway.ToString()) << "}";
    }
    out << "],\n";

    out << "  \"gateways6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const EndDevice *e = dynamic_cast<const EndDevice *>(kv.second.get());
        if(!e || !e->hasGateway6) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"ip\":" << Quote(e->gateway6.ToString()) << "}";
    }
    out << "],\n";

    out << "  \"dhcp6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const EndDevice *e = dynamic_cast<const EndDevice *>(kv.second.get());
        if(!e || !e->dhcp6ServerEnabled) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"start\":" << Quote(e->dhcp6PoolStart.ToString())
            << ",\"end\":" << Quote(e->dhcp6PoolEnd.ToString())
            << ",\"prefix\":" << int(e->dhcp6Prefix);
        if(e->dhcp6HasDns)
            out << ",\"dns\":" << Quote(e->dhcp6Dns.ToString());
        out << "}";
    }
    out << "],\n";

    out << "  \"dhcp6pd\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const EndDevice *e = dynamic_cast<const EndDevice *>(kv.second.get());
        if(!e || !e->dhcp6PdServerEnabled) continue;
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"base\":" << Quote(e->dhcp6PdPoolStart.ToString())
            << ",\"length\":" << int(e->dhcp6PdLength)
            << ",\"count\":" << e->dhcp6PdCount << "}";
    }
    out << "],\n";

    out << "  \"acl\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        auto emit = [&](const std::vector<Router::AclRule> &rules,
                        const char *dir) {
            for(const Router::AclRule &a : rules)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"router\":" << Quote(kv.first)
                    << ",\"dir\":" << Quote(dir)
                    << ",\"action\":" << Quote(a.permit ? "allow" : "deny")
                    << ",\"src\":" << Quote(a.src.ToString())
                    << ",\"dst\":" << Quote(a.dst.ToString())
                    << ",\"proto\":" << Quote(AclProtoName4(a.proto)) << "}";
            }
        };
        emit(r->aclIn, "in");
        emit(r->aclOut, "out");
    }
    out << "],\n";

    out << "  \"acl6\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Router *r = dynamic_cast<const Router *>(kv.second.get());
        if(!r) continue;
        auto emit = [&](const std::vector<Router::Acl6Rule> &rules,
                        const char *dir) {
            for(const Router::Acl6Rule &a : rules)
            {
                if(!first) out << ",";
                first = false;
                out << "{\"router\":" << Quote(kv.first)
                    << ",\"dir\":" << Quote(dir)
                    << ",\"action\":" << Quote(a.permit ? "allow" : "deny")
                    << ",\"src\":" << Quote(a.src.ToString())
                    << ",\"dst\":" << Quote(a.dst.ToString())
                    << ",\"proto\":" << Quote(AclProtoName6(a.proto)) << "}";
            }
        };
        emit(r->acl6In, "in");
        emit(r->acl6Out, "out");
    }
    out << "],\n";

    out << "  \"portQueues\": [";
    first = true;
    for(const auto &kv : topo.devices)
    {
        const Device *d = kv.second.get();
        for(std::size_t i = 0; i < d->portList.size(); ++i)
        {
            const Port *p = d->portList[i];
            if(!p->queue.enabled)
                continue;
            for(std::size_t qi = 0; qi < p->queue.list.size(); ++qi)
            {
                const Port::PortQueue &pq = p->queue.list[qi];
                const char *mgmt = pq.mgmt == Port::QueueRed ? "red"
                                 : pq.mgmt == Port::QueueWred ? "wred"
                                 : "tail-drop";
                if(!first) out << ",";
                first = false;
                out << "{\"port\":" << Quote(kv.first + ":" + std::to_string(i))
                    << ",\"queue\":" << qi
                    << ",\"packets\":" << pq.capacity
                    << ",\"bytes\":" << pq.capacityBytes
                    << ",\"ecn\":" << pq.ecnThreshold
                    << ",\"mgmt\":" << Quote(mgmt)
                    << ",\"ecnMode\":" << Quote(pq.ecnProb ? "red-prob" : "threshold")
                    << ",\"redMin\":" << pq.red.minBytes
                    << ",\"redMax\":" << pq.red.maxBytes
                    << ",\"redMaxP\":" << pq.red.maxP << "}";
            }
        }
    }
    out << "],\n";

    out << "  \"layout\": [";
    first = true;
    for(const auto &kv : layout)
    {
        if(!first) out << ",";
        first = false;
        out << "{\"device\":" << Quote(kv.first)
            << ",\"x\":" << kv.second.first
            << ",\"y\":" << kv.second.second << "}";
    }
    out << "],\n";

    out << "  \"switchHw\": [";
    {
        JsonArray arr(out);
        for(const auto &kv : topo.devices)
        {
            const Switch *sw = dynamic_cast<const Switch *>(kv.second.get());
            if(!sw || (sw->fabricDelay == 0 && sw->fabricSpeedup == 0.0 &&
                       sw->bufferBytes == 0))
                continue;
            std::ostream &o = arr.Item();
            o << "{\"device\":" << Quote(kv.first)
              << ",\"delay\":" << sw->fabricDelay
              << ",\"speedup\":" << sw->fabricSpeedup;
            if(sw->bufferBytes != 0)
                o << ",\"buffer\":" << sw->bufferBytes;
            o << "}";
        }
    }
    out << "],\n";

    out << "  \"pfc\": [";
    {
        JsonArray arr(out);
        for(const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            for(std::size_t i = 0; i < d->portList.size(); ++i)
            {
                const Port *p = d->portList[i];
                if(!p->pfc.enabled)
                    continue;
                arr.Item() << "{\"port\":" << Quote(kv.first + ":" + std::to_string(i))
                           << ",\"xoff\":" << p->pfc.xoffBytes
                           << ",\"xon\":" << p->pfc.xonBytes
                           << ",\"pause\":" << p->pfc.pauseTicks << "}";
            }
        }
    }
    out << "],\n";

    out << "  \"nicRates\": [";
    {
        JsonArray arr(out);
        for(const auto &kv : topo.devices)
        {
            const EndDevice *ed = dynamic_cast<const EndDevice *>(kv.second.get());
            if(!ed || ed->nicRateBps == 0)
                continue;
            arr.Item() << "{\"device\":" << Quote(kv.first)
                       << ",\"rate\":" << ed->nicRateBps << "}";
        }
    }
    out << "],\n";

    out << "  \"queueSched\": [";
    {
        JsonArray arr(out);
        for(const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            for(std::size_t i = 0; i < d->portList.size(); ++i)
            {
                const Port *p = d->portList[i];
                if(p->queue.sched == 0 && p->queue.weights.empty())
                    continue;
                std::ostream &o = arr.Item();
                o << "{\"port\":" << Quote(kv.first + ":" + std::to_string(i))
                  << ",\"sched\":" << Quote(p->queue.sched == 0 ? "sp" : "wrr")
                  << ",\"weights\":[";
                for(std::size_t w = 0; w < p->queue.weights.size(); ++w)
                {
                    if(w) o << ",";
                    o << p->queue.weights[w];
                }
                o << "]}";
            }
        }
    }
    out << "],\n";

    out << "  \"queueClasses\": [";
    {
        JsonArray arr(out);
        for(const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            for(std::size_t i = 0; i < d->portList.size(); ++i)
            {
                const Port *p = d->portList[i];
                const std::string ref = kv.first + ":" + std::to_string(i);
                for(std::size_t v = 0; v < p->queue.classes.dscp.size(); ++v)
                {
                    if(p->queue.classes.dscp[v] < 0)
                        continue;
                    arr.Item() << "{\"port\":" << Quote(ref)
                               << ",\"kind\":\"dscp\",\"value\":" << v
                               << ",\"queue\":" << int(p->queue.classes.dscp[v]) << "}";
                }
                for(std::size_t v = 0; v < p->queue.classes.pcp.size(); ++v)
                {
                    if(p->queue.classes.pcp[v] < 0)
                        continue;
                    arr.Item() << "{\"port\":" << Quote(ref)
                               << ",\"kind\":\"pcp\",\"value\":" << v
                               << ",\"queue\":" << int(p->queue.classes.pcp[v]) << "}";
                }
            }
        }
    }
    out << "],\n";

    out << "  \"faults\": [";
    {
        JsonArray arr(out);
        for(const Topology::FaultSpec &f : topo.faults)
        {
            std::ostream &o = arr.Item();
            o << "{\"at\":" << f.at
              << ",\"target\":" << Quote(f.target)
              << ",\"action\":" << Quote(f.action);
            if(f.kind != "at")
                o << ",\"kind\":" << Quote(f.kind)
                  << ",\"period\":" << f.period
                  << ",\"count\":" << f.count
                  << ",\"up\":" << f.up;
            o << "}";
        }
    }
    out << "]\n";

    out << "}\n";
    return true;
}

bool ParseConfigJson(const std::string &path, std::vector<std::string> &cmds,
                     LayoutMap &layout, std::string &err)
{
    std::ifstream in(path);
    if(!in) { err = "cannot open '" + path + "'"; return false; }

    std::stringstream ss;
    ss << in.rdbuf();
    std::string text = ss.str();

    JVal root;
    try
    {
        Parser p(text);
        root = p.Parse();
    }
    catch(const std::exception &e)
    {
        err = e.what();
        return false;
    }

    if(root.type != JVal::Obj) { err = "top-level JSON must be an object"; return false; }

    ExperimentSpec spec;

    const JVal *devs = root.Get("devices");
    if(devs && devs->type == JVal::Arr)
        for(const auto &d : devs->arr)
            spec.devices.push_back(DeviceSpec{ d.S("name"), d.S("kind") });

    const JVal *ports = root.Get("ports");
    if(ports && ports->type == JVal::Arr)
    {
        for(const auto &p : ports->arr)
        {
            PortSpec ps;
            ps.device = p.S("device");
            ps.mac = p.S("mac");
            ps.ip = p.S("ip");
            ps.prefix = int(p.N("prefix", 0));
            ps.ip6 = p.S("ip6");
            ps.prefix6 = int(p.N("prefix6", 64));
            ps.vlan = int(p.N("vlan", 0));
            ps.tagged = p.B("tagged", false);
            spec.ports.push_back(std::move(ps));
        }
    }

    const JVal *links = root.Get("links");
    if(links && links->type == JVal::Arr)
    {
        for(const auto &l : links->arr)
        {
            LinkSpec ls;
            ls.aDevice = l.S("a_device");
            ls.aPort = int(l.N("a_port"));
            ls.bDevice = l.S("b_device");
            ls.bPort = int(l.N("b_port"));
            ls.delay = static_cast<uint64_t>(static_cast<long long>(l.N("delay", 1)));
            ls.rateBps = static_cast<uint64_t>(l.N("rate", 10000000000.0));
            spec.links.push_back(std::move(ls));
        }
    }

    const JVal *stp = root.Get("stp");
    if(stp && stp->type == JVal::Arr)
    {
        for(const auto &s : stp->arr)
        {
            SwitchSpec ss;
            ss.device = s.S("device");
            ss.priority = int(s.N("priority", 32768));
            ss.mode = s.S("mode", "stp");
            ss.enabled = s.B("enabled", true);
            spec.switches.push_back(std::move(ss));
        }
    }

    const JVal *routes = root.Get("routes");
    if(routes && routes->type == JVal::Arr)
        for(const auto &r : routes->arr)
            spec.routes.push_back(RouteSpec{ r.S("router"), r.S("dst"), r.S("next") });

    const JVal *routes6 = root.Get("routes6");
    if(routes6 && routes6->type == JVal::Arr)
        for(const auto &r : routes6->arr)
            spec.routes6.push_back(RouteSpec{ r.S("router"), r.S("dst"), r.S("next") });

    const JVal *portQueues = root.Get("portQueues");
    if(portQueues && portQueues->type == JVal::Arr)
    {
        for(const auto &q : portQueues->arr)
        {
            QueueSpec qs;
            qs.port = q.S("port");
            qs.queue = uint32_t(q.N("queue", 0));
            qs.packets = uint32_t(q.N("packets", 0));
            qs.bytes = uint32_t(q.N("bytes", 0));
            qs.ecn = uint32_t(q.N("ecn", 0));
            qs.mgmt = q.S("mgmt", "tail-drop");
            qs.ecnMode = q.S("ecnMode", "threshold");
            qs.redMin = uint32_t(q.N("redMin", 0));
            qs.redMax = uint32_t(q.N("redMax", 0));
            qs.redMaxP = q.N("redMaxP", 0.0);
            spec.queues.push_back(std::move(qs));
        }
    }

    AppendTopologyCommands(spec, cmds);

    ForEachJsonEntry(root, "switchHw", [&](const JVal &s) {
        const std::string dev = s.S("device");
        uint64_t delay = uint64_t(s.N("delay", 0));
        double speedup = s.N("speedup", 0.0);
        if(delay != 0)
            cmds.push_back("switch-delay " + dev + " " +
                           std::to_string(delay) + "ns");
        if(speedup > 0.0)
        {
            std::ostringstream ss;
            ss << speedup;
            cmds.push_back("switch-speedup " + dev + " " + ss.str());
        }
        uint64_t buffer = uint64_t(s.N("buffer", 0));
        if(buffer != 0)
            cmds.push_back("switch-buffer " + dev + " " + std::to_string(buffer));
    });

    ForEachJsonEntry(root, "pfc", [&](const JVal &p) {
        const std::string ref = p.S("port");
        cmds.push_back("pfc " + ref + " on");
        uint64_t xoff = uint64_t(p.N("xoff", 0));
        uint64_t xon = uint64_t(p.N("xon", 0));
        uint64_t pause = uint64_t(p.N("pause", 0));
        if(xoff != 0)
            cmds.push_back("pfc " + ref + " xoff " + std::to_string(xoff));
        if(xon != 0)
            cmds.push_back("pfc " + ref + " xon " + std::to_string(xon));
        if(pause != 0)
            cmds.push_back("pfc " + ref + " pause " + std::to_string(pause) + "ns");
    });

    ForEachJsonEntry(root, "nicRates", [&](const JVal &n) {
        cmds.push_back("set-nic " + n.S("device") + " rate " +
                       std::to_string(uint64_t(n.N("rate", 0))));
    });

    ForEachJsonEntry(root, "queueSched", [&](const JVal &s) {
        const std::string sched = s.S("sched", "sp");
        std::string cmd = "port-sched " + s.S("port") + " " + sched;
        const JVal *weights = s.Get("weights");
        if(sched == "wrr" && weights && weights->type == JVal::Arr)
            for(const auto &w : weights->arr)
                if(w.type == JVal::Num)
                    cmd += " " + std::to_string(uint64_t(w.num));
        cmds.push_back(cmd);
    });

    ForEachJsonEntry(root, "queueClasses", [&](const JVal &c) {
        const std::string kind = c.S("kind", "dscp");
        std::string cmd = "port-class " + c.S("port") + " ";
        if(kind == "pcp")
            cmd += "pcp ";
        cmd += std::to_string(uint64_t(c.N("value", 0))) + " " +
               std::to_string(uint64_t(c.N("queue", 0)));
        cmds.push_back(cmd);
    });

    ForEachJsonEntry(root, "faults", [&](const JVal &f) {
        const std::string kind = f.S("kind", "at");
        if(kind == "every")
        {
            std::string cmd = "fault every " +
                              std::to_string(uint64_t(f.N("period", 0))) + "ns " +
                              f.S("target") + " " + f.S("action");
            uint64_t count = uint64_t(f.N("count", 0));
            if(count != 0)
                cmd += " " + std::to_string(count);
            cmds.push_back(cmd);
            return;
        }
        if(kind == "flap")
        {
            uint64_t period = uint64_t(f.N("period", 0));
            uint64_t up = uint64_t(f.N("up", 0));
            uint64_t down = period > up ? period - up : up;
            cmds.push_back("fault flap " + f.S("target") + " " +
                           std::to_string(down) + "ns " + std::to_string(up) + "ns");
            return;
        }
        cmds.push_back("fault at " + std::to_string(uint64_t(f.N("at", 0))) +
                       "ns " + f.S("target") + " " + f.S("action"));
    });

    const JVal *pbr = root.Get("pbr");
    if(pbr && pbr->type == JVal::Arr)
        for(const auto &p : pbr->arr)
            cmds.push_back("pbr " + p.S("router") + " " + p.S("src") + " " +
                           p.S("dst") + " " + Int(p.N("proto")) + " " +
                           p.S("next"));

    const JVal *mroute = root.Get("mroute");
    if(mroute && mroute->type == JVal::Arr)
        for(const auto &m : mroute->arr)
        {
            std::string cmd = "mroute " + m.S("router") + " " +
                              m.S("group") + " " + m.S("in");
            const JVal *outs = m.Get("out");
            if(outs && outs->type == JVal::Arr)
                for(const auto &o : outs->arr)
                    if(o.type == JVal::Str)
                        cmd += " " + o.str;
            cmds.push_back(cmd);
        }

    const JVal *mroute6 = root.Get("mroute6");
    if(mroute6 && mroute6->type == JVal::Arr)
        for(const auto &m : mroute6->arr)
        {
            std::string cmd = "mroute6 " + m.S("router") + " " +
                              m.S("group") + " " + m.S("in");
            const JVal *outs = m.Get("out");
            if(outs && outs->type == JVal::Arr)
                for(const auto &o : outs->arr)
                    if(o.type == JVal::Str)
                        cmd += " " + o.str;
            cmds.push_back(cmd);
        }

    const JVal *pim = root.Get("pim");
    if(pim && pim->type == JVal::Arr)
        for(const auto &p : pim->arr)
            cmds.push_back("pim " + p.S("router") + " on " + p.S("rp"));

    const JVal *pimBsr = root.Get("pimBsr");
    if(pimBsr && pimBsr->type == JVal::Arr)
        for(const auto &p : pimBsr->arr)
            cmds.push_back("pim-bsr " + p.S("router") + " on " +
                           Int(p.N("priority")));

    const JVal *pimCrp = root.Get("pimCrp");
    if(pimCrp && pimCrp->type == JVal::Arr)
        for(const auto &p : pimCrp->arr)
            cmds.push_back("pim-crp " + p.S("router") + " on " +
                           p.S("rp") + " " + Int(p.N("priority")) + " " +
                           p.S("group") + "/" + Int(p.N("prefixLen")));

    const JVal *pim6 = root.Get("pim6");
    if(pim6 && pim6->type == JVal::Arr)
        for(const auto &p : pim6->arr)
            cmds.push_back("pim6 " + p.S("router") + " on " + p.S("rp"));

    const JVal *pim6Bsr = root.Get("pim6Bsr");
    if(pim6Bsr && pim6Bsr->type == JVal::Arr)
        for(const auto &p : pim6Bsr->arr)
            cmds.push_back("pim6-bsr " + p.S("router") + " on " +
                           Int(p.N("priority")));

    const JVal *pim6Crp = root.Get("pim6Crp");
    if(pim6Crp && pim6Crp->type == JVal::Arr)
        for(const auto &p : pim6Crp->arr)
            cmds.push_back("pim6-crp " + p.S("router") + " on " +
                           p.S("rp") + " " + Int(p.N("priority")) + " " +
                           p.S("group") + "/" + Int(p.N("prefixLen")));

    const JVal *vrfs = root.Get("vrfs");
    if(vrfs && vrfs->type == JVal::Arr)
        for(const auto &v : vrfs->arr)
            cmds.push_back("vrf " + v.S("router") + " create " + v.S("name"));

    const JVal *vrfPorts = root.Get("vrfPorts");
    if(vrfPorts && vrfPorts->type == JVal::Arr)
        for(const auto &v : vrfPorts->arr)
            cmds.push_back("vrf " + v.S("router") + " " + v.S("port") + " " +
                           v.S("name"));

    const JVal *vrfRoutes = root.Get("vrfRoutes");
    if(vrfRoutes && vrfRoutes->type == JVal::Arr)
        for(const auto &v : vrfRoutes->arr)
            cmds.push_back("vrf-route " + v.S("router") + " " + v.S("vrf") +
                           " " + v.S("dst") + " " + v.S("next"));

    const JVal *qosMarks = root.Get("qosMarks");
    if(qosMarks && qosMarks->type == JVal::Arr)
        for(const auto &q : qosMarks->arr)
            cmds.push_back("qos-mark " + q.S("router") + " " + q.S("port") +
                           " " + Int(q.N("dscp")));

    const JVal *qosPolice = root.Get("qosPolice");
    if(qosPolice && qosPolice->type == JVal::Arr)
        for(const auto &q : qosPolice->arr)
            cmds.push_back("qos-police " + q.S("router") + " " + q.S("port") +
                           " " + Int(q.N("pps")));

    const JVal *qosShape = root.Get("qosShape");
    if(qosShape && qosShape->type == JVal::Arr)
        for(const auto &q : qosShape->arr)
            cmds.push_back("qos-shape " + q.S("router") + " " + q.S("port") +
                           " " + Int(q.N("pps")));

    const JVal *qosPriority = root.Get("qosPriority");
    if(qosPriority && qosPriority->type == JVal::Arr)
        for(const auto &q : qosPriority->arr)
            cmds.push_back("qos-priority " + q.S("router") + " " + q.S("port") +
                           " " + Int(q.N("dscp")));

    const JVal *qosRemarks = root.Get("qosRemarks");
    if(qosRemarks && qosRemarks->type == JVal::Arr)
        for(const auto &q : qosRemarks->arr)
            cmds.push_back("qos-remark " + q.S("router") + " " + q.S("port") +
                           " " + Int(q.N("from")) + " " + Int(q.N("to")));

    const JVal *gws = root.Get("gateways");
    if(gws && gws->type == JVal::Arr)
        for(const auto &g : gws->arr)
            cmds.push_back("set-gateway " + g.S("device") + " " + g.S("ip"));

    const JVal *gws6 = root.Get("gateways6");
    if(gws6 && gws6->type == JVal::Arr)
        for(const auto &g : gws6->arr)
            cmds.push_back("set-gateway6 " + g.S("device") + " " + g.S("ip"));

    const JVal *dhcp6 = root.Get("dhcp6");
    if(dhcp6 && dhcp6->type == JVal::Arr)
        for(const auto &d : dhcp6->arr)
        {
            std::string cmd = "dhcp6-server " + d.S("device") + " on " +
                              d.S("start") + " " + d.S("end") + " " +
                              Int(d.N("prefix", 64));
            std::string dns = d.S("dns");
            if(!dns.empty())
                cmd += " " + dns;
            cmds.push_back(cmd);
        }

    const JVal *dhcp6pd = root.Get("dhcp6pd");
    if(dhcp6pd && dhcp6pd->type == JVal::Arr)
        for(const auto &d : dhcp6pd->arr)
            cmds.push_back("dhcp6-pd-server " + d.S("device") + " on " +
                           d.S("base") + " " + Int(d.N("length", 56)) +
                           " " + Int(d.N("count", 254)));

    const JVal *acls = root.Get("acl");
    if(acls && acls->type == JVal::Arr)
        for(const auto &a : acls->arr)
            cmds.push_back("acl " + a.S("router") + " " + a.S("dir") + " " +
                           a.S("action") + " " + a.S("src") + " " +
                           a.S("dst") + " " + a.S("proto"));

    const JVal *acls6 = root.Get("acl6");
    if(acls6 && acls6->type == JVal::Arr)
        for(const auto &a : acls6->arr)
            cmds.push_back("acl6 " + a.S("router") + " " + a.S("dir") + " " +
                           a.S("action") + " " + a.S("src") + " " +
                           a.S("dst") + " " + a.S("proto"));

    const JVal *nat = root.Get("nat");
    if(nat && nat->type == JVal::Arr)
        for(const auto &n : nat->arr)
            cmds.push_back("nat " + n.S("router") + " on " +
                           n.S("inside") + " " + n.S("outside"));

    const JVal *natForwards = root.Get("natForwards");
    if(natForwards && natForwards->type == JVal::Arr)
        for(const auto &n : natForwards->arr)
            cmds.push_back("nat-port " + n.S("router") + " " + n.S("proto") +
                           " " + Int(n.N("public")) + " " + n.S("inside-ip") +
                           " " + Int(n.N("inside-port")));

    const JVal *stpPorts = root.Get("stpPorts");
    if(stpPorts && stpPorts->type == JVal::Arr)
        for(const auto &s : stpPorts->arr)
        {
            cmds.push_back("set-stp-portfast " + s.S("switch") + " " +
                           s.S("port") + " " +
                           (s.B("portfast", false) ? "on" : "off"));
            cmds.push_back("set-stp-bpdu-guard " + s.S("switch") + " " +
                           s.S("port") + " " +
                           (s.B("guard", false) ? "on" : "off"));
        }

    const JVal *span = root.Get("span");
    if(span && span->type == JVal::Arr)
        for(const auto &s : span->arr)
            cmds.push_back("span " + s.S("switch") + " " + s.S("src") +
                           " " + s.S("dst"));

    const JVal *lldp = root.Get("lldp");
    if(lldp && lldp->type == JVal::Arr)
        for(const auto &v : lldp->arr)
            if(v.type == JVal::Str && !v.str.empty())
                cmds.push_back("lldp " + v.str + " on");

    const JVal *snmp = root.Get("snmp");
    if(snmp && snmp->type == JVal::Arr)
        for(const auto &s : snmp->arr)
        {
            std::string community = s.S("community");
            if(!community.empty())
                cmds.push_back("snmp " + s.S("device") + " on " +
                               community);
            std::string name = s.S("name");
            if(!name.empty())
                cmds.push_back("snmp-name " + s.S("device") + " " + name);
            std::string contact = s.S("contact");
            if(!contact.empty())
                cmds.push_back("snmp-contact " + s.S("device") + " " +
                               contact);
            std::string location = s.S("location");
            if(!location.empty())
                cmds.push_back("snmp-location " + s.S("device") + " " +
                               location);
            std::string v3user = s.S("v3user");
            if(!v3user.empty())
            {
                std::string v3auth = s.S("v3auth", "none");
                std::string cmd = "snmp-v3 ";
                cmd += s.S("device");
                cmd += " on ";
                cmd += v3user;
                cmd += ' ';
                cmd += v3auth;
                std::string v3pass = s.S("v3pass");
                if(v3auth != "none")
                {
                    cmd += ' ';
                    cmd += (v3pass.empty() ? "-" : v3pass);
                }
                if(v3auth != "none" && s.B("v3priv", false))
                    cmd += " priv";
                cmds.push_back(std::move(cmd));
            }
        }

    const JVal *ra = root.Get("ra");
    if(ra && ra->type == JVal::Arr)
        for(const auto &r : ra->arr)
            cmds.push_back("ra " + r.S("router") + " " + r.S("port") + " on");

    const JVal *slaac = root.Get("slaac");
    if(slaac && slaac->type == JVal::Arr)
        for(const auto &s : slaac->arr)
            cmds.push_back("slaac " + s.S("device") + " " + s.S("port") + " on");

    const JVal *ospfVlinks = root.Get("ospfVlinks");
    if(ospfVlinks && ospfVlinks->type == JVal::Arr)
        for(const auto &v : ospfVlinks->arr)
            cmds.push_back("ospf-virtual-link " + v.S("router") + " " +
                           v.S("area") + " " + v.S("id"));

    const JVal *ospf6 = root.Get("ospf6");
    if(ospf6 && ospf6->type == JVal::Arr)
        for(const auto &v : ospf6->arr)
        {
            if(v.S("id") != "0.0.0.0" && !v.S("id").empty())
                cmds.push_back("ospf6-router-id " + v.S("router") + " " +
                               v.S("id"));
            if(v.B("default", false))
                cmds.push_back("ospf6-default-originate " + v.S("router") +
                               " on " + Int(v.N("defaultMetric", 20)) + " " +
                               (v.B("defaultType2", true) ? "type2" : "type1"));
            if(v.B("redistConnected", false))
                cmds.push_back("ospf6-redistribute " + v.S("router") +
                               " connected " + Int(v.N("redistMetric", 20)) + " " +
                               (v.B("redistType2", true) ? "type2" : "type1"));
            else if(v.B("redistStatic", false))
                cmds.push_back("ospf6-redistribute " + v.S("router") +
                               " static " + Int(v.N("redistMetric", 20)) + " " +
                               (v.B("redistType2", true) ? "type2" : "type1"));
        }

    const JVal *ospf6Ports = root.Get("ospf6Ports");
    if(ospf6Ports && ospf6Ports->type == JVal::Arr)
        for(const auto &v : ospf6Ports->arr)
        {
            cmds.push_back("ospf6-area " + v.S("router") + " " + v.S("port") +
                           " " + v.S("area", "0.0.0.0"));
            cmds.push_back("ospf6-cost " + v.S("router") + " " + v.S("port") +
                           " " + Int(v.N("cost", 10)));
            cmds.push_back("ospf6-passive " + v.S("router") + " " +
                           v.S("port") + " " +
                           (v.B("passive", false) ? "on" : "off"));
        }

    const JVal *ospf6Areas = root.Get("ospf6Areas");
    if(ospf6Areas && ospf6Areas->type == JVal::Arr)
        for(const auto &v : ospf6Areas->arr)
            cmds.push_back("ospf6-area-type " + v.S("router") + " " +
                           v.S("area") + " " + v.S("type", "normal"));

    const JVal *ospf6Vlinks = root.Get("ospf6Vlinks");
    if(ospf6Vlinks && ospf6Vlinks->type == JVal::Arr)
        for(const auto &v : ospf6Vlinks->arr)
            cmds.push_back("ospf6-virtual-link " + v.S("router") + " " +
                           v.S("area") + " " + v.S("id") + " " +
                           v.S("ip"));

    const JVal *ospf6Auth = root.Get("ospf6Auth");
    if(ospf6Auth && ospf6Auth->type == JVal::Arr)
        for(const auto &v : ospf6Auth->arr)
        {
            std::string cmd = "ospf6-auth " + v.S("router") + " " +
                              v.S("port") + " " + v.S("alg", "none");
            if(v.S("alg", "none") != "none")
                cmd += " " + v.S("key") + " " +
                       Int(v.N("spi", 1));
            cmds.push_back(cmd);
        }

    const JVal *ospf6Externals = root.Get("ospf6Externals");
    if(ospf6Externals && ospf6Externals->type == JVal::Arr)
        for(const auto &v : ospf6Externals->arr)
            cmds.push_back("ospf6-external " + v.S("router") + " " +
                           v.S("prefix") + " " + Int(v.N("metric", 20)) + " " +
                           (v.B("type2", true) ? "type2" : "type1"));

    if(ospf6 && ospf6->type == JVal::Arr)
        for(const auto &v : ospf6->arr)
            if(v.B("enabled", false))
                cmds.push_back("ospf6 " + v.S("router") + " on");

    const JVal *vrrp = root.Get("vrrp");
    if(vrrp && vrrp->type == JVal::Arr)
        for(const auto &v : vrrp->arr)
            cmds.push_back("vrrp " + v.S("router") + " " + v.S("port") + " " +
                           Int(v.N("vrid")) + " " + v.S("vip") + " " +
                           Int(v.N("priority", 100)));

    const JVal *vrrp6 = root.Get("vrrp6");
    if(vrrp6 && vrrp6->type == JVal::Arr)
        for(const auto &v : vrrp6->arr)
            cmds.push_back("vrrp6 " + v.S("router") + " " + v.S("port") + " " +
                           Int(v.N("vrid")) + " " + v.S("vip") + " " +
                           Int(v.N("priority", 100)));

    const JVal *lacp = root.Get("lacp");
    if(lacp && lacp->type == JVal::Arr)
        for(const auto &l : lacp->arr)
            cmds.push_back("lacp " + l.S("switch") + " " + l.S("port") + " " +
                           Int(l.N("key")) + " " + l.S("mode", "active"));

    const JVal *dhcpSnooping = root.Get("dhcpSnooping");
    if(dhcpSnooping && dhcpSnooping->type == JVal::Arr)
        for(const auto &s : dhcpSnooping->arr)
        {
            if(s.B("enabled", false))
                cmds.push_back("dhcp-snooping " + s.S("switch") + " on");
            if(s.B("arp", false))
                cmds.push_back("arp-inspection " + s.S("switch") + " on");
        }

    const JVal *dhcpTrust = root.Get("dhcpTrust");
    if(dhcpTrust && dhcpTrust->type == JVal::Arr)
        for(const auto &t : dhcpTrust->arr)
            cmds.push_back("dhcp-snooping " + t.S("switch") + " trust " +
                           t.S("port") + " on");

    const JVal *igmpSnooping = root.Get("igmpSnooping");
    if(igmpSnooping && igmpSnooping->type == JVal::Arr)
        for(const auto &s : igmpSnooping->arr)
            cmds.push_back("igmp-snooping " + s.S("switch") + " on");

    const JVal *igmpGroups = root.Get("igmpGroups");
    if(igmpGroups && igmpGroups->type == JVal::Arr)
        for(const auto &g : igmpGroups->arr)
            cmds.push_back("igmp-join " + g.S("device") + " " +
                           g.S("group"));

    const JVal *portSecurity = root.Get("portSecurity");
    if(portSecurity && portSecurity->type == JVal::Arr)
        for(const auto &p : portSecurity->arr)
            cmds.push_back("port-security " + p.S("switch") + " " +
                           p.S("port") + " max " + Int(p.N("max")) + " " +
                           p.S("action", "shutdown"));

    const JVal *stormControl = root.Get("stormControl");
    if(stormControl && stormControl->type == JVal::Arr)
        for(const auto &s : stormControl->arr)
            cmds.push_back("storm-control " + s.S("switch") + " " +
                           s.S("port") + " " + s.S("kind") + " " +
                           Int(s.N("pps")));

    const JVal *bgp = root.Get("bgp");
    if(bgp && bgp->type == JVal::Arr)
    {
        for(const auto &b : bgp->arr)
        {
            std::string router = b.S("router");
            if(router.empty())
                continue;
            unsigned long long asn = (unsigned long long)b.N("as", 0);
            if(asn != 0)
                cmds.push_back("bgp-as " + router + " " +
                               std::to_string(asn));
            std::string id = b.S("id");
            if(!id.empty())
            {
                std::string cmd = "bgp-router-id ";
                cmd += router;
                cmd += ' ';
                cmd += id;
                cmds.push_back(std::move(cmd));
            }

            const JVal *neighbors = b.Get("neighbors");
            if(neighbors && neighbors->type == JVal::Arr)
                for(const auto &n : neighbors->arr)
                {
                    cmds.push_back("bgp-neighbor " + router + " " +
                                   n.S("ip") + " " +
                                   std::to_string((unsigned long long)
                                                  n.N("as", 0)));
                    if(n.B("shutdown", false))
                        cmds.push_back("bgp-shutdown " + router + " " +
                                       n.S("ip") + " on");
                }

            const JVal *networks = b.Get("networks");
            if(networks && networks->type == JVal::Arr)
                for(const auto &n : networks->arr)
                    if(n.type == JVal::Str)
                        cmds.push_back("bgp-network " + router + " " + n.str);

            const JVal *networks6 = b.Get("networks6");
            if(networks6 && networks6->type == JVal::Arr)
                for(const auto &n : networks6->arr)
                    if(n.type == JVal::Str)
                        cmds.push_back("bgp-network6 " + router + " " + n.str);

            const JVal *aggregates = b.Get("aggregates");
            if(aggregates && aggregates->type == JVal::Arr)
                for(const auto &a : aggregates->arr)
                    cmds.push_back("bgp-aggregate " + router + " " +
                                   a.S("prefix") +
                                   (a.B("summaryOnly", false)
                                        ? " summary-only" : ""));

            if(b.B("reflector", false))
                cmds.push_back("bgp-reflector " + router + " on");
            const JVal *rrClients = b.Get("rrClients");
            if(rrClients && rrClients->type == JVal::Arr)
                for(const auto &c : rrClients->arr)
                    if(c.type == JVal::Str)
                        cmds.push_back("bgp-rr-client " + router + " " +
                                       c.str + " on");

            const JVal *localPref = b.Get("localPref");
            if(localPref && localPref->type == JVal::Arr)
                for(const auto &p : localPref->arr)
                    cmds.push_back("bgp-local-pref " + router + " " +
                                   p.S("ip") + " " +
                                   std::to_string((unsigned long long)
                                                  p.N("value", 0)));

            const JVal *med = b.Get("med");
            if(med && med->type == JVal::Arr)
                for(const auto &m : med->arr)
                    cmds.push_back("bgp-med " + router + " " +
                                   m.S("prefix") + " " +
                                   std::to_string((unsigned long long)
                                                  m.N("value", 0)));

            const JVal *prepend = b.Get("prepend");
            if(prepend && prepend->type == JVal::Arr)
                for(const auto &p : prepend->arr)
                    cmds.push_back("bgp-prepend " + router + " " +
                                   p.S("prefix") + " " +
                                   std::to_string((unsigned long long)
                                                  p.N("count", 0)));

            const JVal *inFilters = b.Get("inFilters");
            if(inFilters && inFilters->type == JVal::Arr)
                for(const auto &f : inFilters->arr)
                    cmds.push_back("bgp-filter " + router + " " +
                                   f.S("ip") + " in " + f.S("action") +
                                   " " + f.S("prefix"));

            const JVal *outFilters = b.Get("outFilters");
            if(outFilters && outFilters->type == JVal::Arr)
                for(const auto &f : outFilters->arr)
                    cmds.push_back("bgp-filter " + router + " " +
                                   f.S("ip") + " out " + f.S("action") +
                                   " " + f.S("prefix"));

            const JVal *asFilters = b.Get("asFilters");
            if(asFilters && asFilters->type == JVal::Arr)
                for(const auto &f : asFilters->arr)
                    cmds.push_back("bgp-as-filter " + router + " " +
                                   f.S("ip") + " " + f.S("action") + " " +
                                   std::to_string((unsigned long long)
                                                  f.N("asn", 0)));

            const JVal *communities = b.Get("communities");
            if(communities && communities->type == JVal::Arr)
                for(const auto &c : communities->arr)
                    cmds.push_back("bgp-community " + router + " " +
                                   c.S("prefix") + " " + c.S("value"));

            const JVal *communityFilters = b.Get("communityFilters");
            if(communityFilters && communityFilters->type == JVal::Arr)
                for(const auto &f : communityFilters->arr)
                    cmds.push_back("bgp-community-filter " + router + " " +
                                   f.S("ip") + " " + f.S("action") + " " +
                                   f.S("value"));

            const JVal *extCommunities = b.Get("extCommunities");
            if(extCommunities && extCommunities->type == JVal::Arr)
                for(const auto &c : extCommunities->arr)
                    cmds.push_back("bgp-route-target " + router + " " +
                                   c.S("prefix") + " " + c.S("value"));

            const JVal *extFilters = b.Get("extFilters");
            if(extFilters && extFilters->type == JVal::Arr)
                for(const auto &f : extFilters->arr)
                    cmds.push_back("bgp-route-target-filter " + router + " " +
                                   f.S("ip") + " " + f.S("action") + " " +
                                   f.S("value"));

            const JVal *maxPrefix = b.Get("maxPrefix");
            if(maxPrefix && maxPrefix->type == JVal::Arr)
                for(const auto &m : maxPrefix->arr)
                    cmds.push_back("bgp-max-prefix " + router + " " +
                                   m.S("ip") + " " +
                                   std::to_string((unsigned long long)
                                                  m.N("max", 0)));

            if(b.B("enabled", false))
                cmds.push_back("bgp " + router + " on");
        }
    }

    const JVal *lay = root.Get("layout");
    if(lay && lay->type == JVal::Arr)
    {
        for(const auto &e : lay->arr)
        {
            std::string dev = e.S("device");
            if(dev.empty()) continue;
            layout[dev] = { int(e.N("x", 0)), int(e.N("y", 0)) };
        }
    }

    return true;
}

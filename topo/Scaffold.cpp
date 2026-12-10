#include "Scaffold.hpp"

#include <filesystem>
#include <fstream>
#include <system_error>

namespace
{
    const char *BasicScenario()
    {
        return
            "add-device PC1 end\n"
            "add-device SW1 switch\n"
            "add-device PC2 end\n"
            "add-port PC1 aa:aa:aa:aa:00:01 10.0.0.1/24\n"
            "add-port PC2 aa:aa:aa:aa:00:02 10.0.0.2/24\n"
            "add-port SW1 aa:aa:aa:aa:00:11\n"
            "add-port SW1 aa:aa:aa:aa:00:12\n"
            "connect PC1:0 SW1:0\n"
            "connect PC2:0 SW1:1\n"
            "ping PC1 10.0.0.2\n"
            "run 50\n";
    }

    const char *Ospf6Scenario()
    {
        return
            "add-device PC1 end\n"
            "add-device PC2 end\n"
            "add-device R1 router\n"
            "add-device R2 router\n"
            "add-port PC1 aa:aa:aa:aa:01:01\n"
            "add-port R1 aa:00:00:00:01:01\n"
            "add-port R1 aa:00:00:00:01:02\n"
            "add-port R2 aa:00:00:00:02:01\n"
            "add-port R2 aa:00:00:00:02:02\n"
            "add-port PC2 aa:aa:aa:aa:02:02\n"
            "connect PC1:0 R1:0\n"
            "connect R1:1 R2:0\n"
            "connect R2:1 PC2:0\n"
            "set-ip6 PC1:0 2001:db8:1::1/64\n"
            "set-ip6 R1:0 2001:db8:1::254/64\n"
            "set-ip6 R1:1 2001:db8:12::1/64\n"
            "set-ip6 R2:0 2001:db8:12::2/64\n"
            "set-ip6 R2:1 2001:db8:2::254/64\n"
            "set-ip6 PC2:0 2001:db8:2::2/64\n"
            "set-gateway6 PC1 2001:db8:1::254\n"
            "set-gateway6 PC2 2001:db8:2::254\n"
            "ospf6-router-id R1 1.1.1.1\n"
            "ospf6-router-id R2 2.2.2.2\n"
            "ospf6 R1 on\n"
            "ospf6 R2 on\n"
            "run 200\n"
            "ping6 PC1 2001:db8:2::2\n"
            "run 500\n";
    }

    const char *MulticastScenario()
    {
        return
            "add-device PC1 end\n"
            "add-device PC2 end\n"
            "add-device R1 router\n"
            "add-port PC1 aa:aa:aa:aa:03:01 10.1.0.1/24\n"
            "add-port PC2 aa:aa:aa:aa:03:02 10.2.0.1/24\n"
            "add-port R1 aa:00:00:00:03:01 10.1.0.254/24\n"
            "add-port R1 aa:00:00:00:03:02 10.2.0.254/24\n"
            "connect PC1:0 R1:0\n"
            "connect PC2:0 R1:1\n"
            "set-gateway PC1 10.1.0.254\n"
            "set-gateway PC2 10.2.0.254\n"
            "igmp-join PC2 239.1.1.1\n"
            "mroute R1 239.1.1.1 R1:0 R1:1\n"
            "multicast-send PC1 239.1.1.1 5000 hello\n"
            "run 100\n";
    }

    const char *Scenario(const std::string &tmpl)
    {
        if(tmpl == "ospf6") return Ospf6Scenario();
        if(tmpl == "multicast") return MulticastScenario();
        return BasicScenario();
    }

    std::string Readme(const std::string &tmpl)
    {
        return
            "# yanas net project\n\n"
            "Template: `" + tmpl + "`\n\n"
            "Run the lab:\n\n"
            "```sh\n"
            "ysn lab.txt\n"
            "```\n\n"
            "Inspect and verify:\n\n"
            "```sh\n"
            "ysn --report lab.txt\n"
            "ysn --digest lab.txt\n"
            "```\n\n"
            "Keep scenarios in text so results are diffable and CI-friendly.\n";
    }

    bool SameExists(const std::filesystem::path &p, bool force,
                    std::string &err)
    {
        if(!std::filesystem::exists(p))
            return false;
        if(force)
            return false;
        err = "'" + p.string() + "' already exists (use --force)";
        return true;
    }
}

std::vector<std::string> Scaffold::Templates()
{
    return { "basic", "ospf6", "multicast" };
}

bool Scaffold::Init(const std::string &dir, const std::string &tmpl,
                    bool force, std::string &err,
                    std::vector<std::string> &created)
{
    std::error_code ec;
    std::filesystem::path root = std::filesystem::absolute(dir, ec);
    if(ec)
    {
        err = "cannot resolve '" + dir + "'";
        return false;
    }
    std::filesystem::create_directories(root, ec);
    if(ec)
    {
        err = "cannot create '" + root.string() + "'";
        return false;
    }

    std::filesystem::path lab = root / "lab.txt";
    std::filesystem::path readme = root / "README.md";
    std::filesystem::path ignore = root / ".gitignore";
    std::filesystem::path marker = root / ".ysn-project";
    if(SameExists(lab, force, err) || SameExists(readme, force, err) ||
       SameExists(ignore, force, err))
        return false;

    {
        std::ofstream out(lab, std::ios::binary | std::ios::trunc);
        if(!out)
        {
            err = "cannot write '" + lab.string() + "'";
            return false;
        }
        out << Scenario(tmpl);
    }
    {
        std::ofstream out(readme, std::ios::binary | std::ios::trunc);
        if(!out)
        {
            err = "cannot write '" + readme.string() + "'";
            return false;
        }
        out << Readme(tmpl);
    }
    {
        std::ofstream out(ignore, std::ios::binary | std::ios::trunc);
        if(!out)
        {
            err = "cannot write '" + ignore.string() + "'";
            return false;
        }
        out << "build/\ndist/\n*.pcap\n";
    }
    {
        std::ofstream out(marker, std::ios::binary | std::ios::trunc);
        if(out)
            out << "template=" << tmpl << "\n";
    }

    created = { lab.string(), readme.string(), ignore.string(),
                marker.string() };
    return true;
}

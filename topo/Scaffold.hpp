#pragma once

#include <string>
#include <vector>

namespace Scaffold
{
    std::vector<std::string> Templates();

    bool Init(const std::string &dir, const std::string &tmpl, bool force,
              std::string &err, std::vector<std::string> &created);
}

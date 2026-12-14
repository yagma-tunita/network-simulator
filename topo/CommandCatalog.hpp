#pragma once

#include <string>
#include <string_view>
#include <vector>

struct CommandInfo
{
    std::string_view name;
    std::string_view usage;
};

const std::vector<CommandInfo> &Commands();
const CommandInfo *FindCommand(const std::string &name);
std::vector<std::string> CompleteCommand(const std::string &prefix);

#pragma once

#include <ostream>

struct Topology;

int LintTopology(Topology &topo, bool strict, std::ostream &out);

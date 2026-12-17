// yanas net unit tests — entry point.
#include "unit_tests.hpp"
#include <cstdio>

int main() {
  RunCoreTests();
  RunEngineTests();
  RunHardwareTests();
  RunRoutingTests();
  RunNetstackTests();
  std::printf("%d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}

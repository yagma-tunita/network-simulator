CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2
WERROR ?= 1
ifeq ($(WERROR),1)
CXXFLAGS += -Werror
endif
COVERAGE ?= 0
LDFLAGS ?=

VERSION := $(shell cat VERSION 2>/dev/null || echo 0.0.0)
PREFIX ?= /usr/local

CC ?= cc
GO ?= go
AR ?= ar

LUA_DIR := third_party/lua
BUILD ?= build
LUA_SRCS := $(wildcard $(LUA_DIR)/*.c)
LUA_OBJS := $(patsubst $(LUA_DIR)/%.c,$(BUILD)/lua/%.o,$(LUA_SRCS))
LUA_LIB := $(BUILD)/liblua.a

CXXFLAGS += -DHAVE_LUA -I$(LUA_DIR)

ifeq ($(COVERAGE),1)
CXXFLAGS += -O0 -g --coverage
COVERAGE_LDFLAGS := --coverage
endif

LIB_SRCS := $(wildcard core/*.cpp device/*.cpp device/end/*.cpp device/router/*.cpp link/*.cpp engine/*.cpp topo/*.cpp netstack/*.cpp)
APP_SRCS := $(wildcard app/*.cpp)
SRCS := $(LIB_SRCS) $(APP_SRCS) script/LuaScript.cpp
LDLIBS := $(LUA_LIB) -lm

OBJS := $(patsubst %.cpp,$(BUILD)/obj/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)
TARGET := ysn

SANFLAGS := -std=c++17 -Wall -Wextra -Werror -O1 -g \
            -fsanitize=address,undefined -fno-omit-frame-pointer -iquote .
ifeq ($(shell uname -s),Darwin)
ASAN_ENV := ASAN_OPTIONS=detect_leaks=0
else
ASAN_ENV := ASAN_OPTIONS=detect_leaks=1
endif

UNIT_SRC := $(wildcard tests/unit/*.cpp)
UNIT_BIN := $(BUILD)/unit_tests
FUZZ_SRC := tests/fuzz_parsers.cpp
FUZZ_BIN := $(BUILD)/fuzz_parsers

.PHONY: all clean test test-parallel golden unit fuzz san tidy dist install coverage coverage-fast soak perf check tools gotest pcapcheck

TIDY ?= clang-tidy

all: $(TARGET)

$(TARGET): $(OBJS) $(LUA_LIB)
	$(CXX) $(CXXFLAGS) $(OBJS) -o $@ $(LDLIBS) $(LDFLAGS) $(COVERAGE_LDFLAGS)

$(BUILD)/obj/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/lua/%.o: $(LUA_DIR)/%.c
	@mkdir -p $(BUILD)/lua
	$(CC) -O2 -I$(LUA_DIR) -c $< -o $@

$(LUA_LIB): $(LUA_OBJS)
	$(AR) rcs $@ $^

$(UNIT_BIN): $(UNIT_SRC) $(LIB_SRCS) app/LineEditor.cpp
	@mkdir -p $(BUILD)
	$(CXX) $(SANFLAGS) $(UNIT_SRC) $(LIB_SRCS) app/LineEditor.cpp -o $@

$(FUZZ_BIN): $(FUZZ_SRC) $(LIB_SRCS) app/LineEditor.cpp
	@mkdir -p $(BUILD)
	$(CXX) $(SANFLAGS) $(FUZZ_SRC) $(LIB_SRCS) app/LineEditor.cpp -o $@

unit: $(UNIT_BIN)
	./$(UNIT_BIN)

fuzz: $(FUZZ_BIN)
	./$(FUZZ_BIN)

san: $(UNIT_BIN) $(FUZZ_BIN)
	$(ASAN_ENV) ./$(UNIT_BIN)
	$(ASAN_ENV) ./$(FUZZ_BIN)

tidy:
	@for f in $(LIB_SRCS) $(APP_SRCS); do \
		echo "clang-tidy $$f"; \
		$(TIDY) $$f -- -std=c++17 -iquote . $(LUA_CFLAGS) || exit 1; \
	done

dist: $(TARGET)
	@mkdir -p dist
	tar czf dist/yanas-net-$(VERSION).tar.gz \
		--exclude='*.o' --exclude='*.a' --exclude='*.d' --exclude='dist' \
		core device link engine topo netstack app script tests win docs examples third_party packaging tools \
		CMakeLists.txt Makefile .github .clang-tidy .gitignore .gitattributes \
		$(TARGET) \
		$(if $(wildcard ysn.exe),ysn.exe) \
		README.md LICENSE COPYRIGHT THIRD_PARTY_NOTICES.md SOURCE-CODE.md \
		CONTRIBUTING.md SECURITY.md VERSION CHANGELOG.md DEVELOPMENT_LOG.md
	@echo "wrote dist/yanas-net-$(VERSION).tar.gz"

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/ysn
	install -d $(DESTDIR)$(PREFIX)/share/man/man1
	install -m 644 docs/ysn.1 $(DESTDIR)$(PREFIX)/share/man/man1/ysn.1
	@echo "installed ysn to $(DESTDIR)$(PREFIX)/bin"

coverage:
	bash tests/coverage.sh

test-parallel: $(TARGET)
	bash tests/run_tests_parallel.sh -j $${JOBS:-4}

coverage-fast:
	COV_TEST_TIMEOUT=8 COVERAGE_MIN=84 bash tests/coverage.sh

soak:
	bash tests/soak.sh

perf:
	bash tests/perf.sh

check: test gotest coverage soak perf pcapcheck
	@echo "check complete"

tools:
	@mkdir -p build
	cd tools/ynstress && $(GO) build -o ../../build/ynstress ./cmd/ynstress
	cd tools/ynpcap && $(GO) build -o ../../build/ynpcap ./cmd/ynpcap
	@echo "built build/ynstress and build/ynpcap"

gotest:
	cd tools/ynstress && $(GO) test ./...
	cd tools/ynpcap && $(GO) test ./...

pcapcheck: tools $(TARGET)
	bash tests/pcap_conformance.sh

test: $(UNIT_BIN) $(FUZZ_BIN) $(TARGET)
	$(ASAN_ENV) ./$(UNIT_BIN)
	$(ASAN_ENV) ./$(FUZZ_BIN)
	bash tests/run_tests_parallel.sh -j $${JOBS:-4}
	bash tests/golden.sh

golden:
	bash tests/golden.sh

clean:
	rm -f $(TARGET)
	rm -rf build
	find . \( -name '*.o' -o -name '*.d' \) -delete 2>/dev/null || true
	find . \( -name '*.gcda' -o -name '*.gcno' \) -delete 2>/dev/null || true
	rm -f *.gcov

-include $(DEPS)

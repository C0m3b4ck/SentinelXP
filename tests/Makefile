# SentinelXP Automated Tests
# Compiles and runs unit tests for the core engine on the host (Linux).
# Engine lives in ../src/core, public API in ../include/sentinel.

CXX ?= g++
CXXFLAGS = -std=c++98 -Wall -Wextra -O2 -I.. -I../include
LDFLAGS = -lpthread -lX11

BUILD_DIR = build
SRC_DIR = ../src/core

# Every core module is compiled into every test binary. This trades a little
# build time for a dependency list that can never go stale as modules start
# using shared helpers (Str, Platform, Logger, Sha256).
CORE = \
	$(SRC_DIR)/app_state.cpp \
	$(SRC_DIR)/cache_cleaner.cpp \
	$(SRC_DIR)/engine.cpp \
	$(SRC_DIR)/filename_analyzer.cpp \
	$(SRC_DIR)/fortifier.cpp \
	$(SRC_DIR)/hardening_survey.cpp \
	$(SRC_DIR)/hash_algos.cpp \
	$(SRC_DIR)/hash_db.cpp \
	$(SRC_DIR)/integrity.cpp \
	$(SRC_DIR)/logger.cpp \
	$(SRC_DIR)/network.cpp \
	$(SRC_DIR)/pe_parser.cpp \
	$(SRC_DIR)/platform.cpp \
	$(SRC_DIR)/pup_scanner.cpp \
	$(SRC_DIR)/quarantine.cpp \
	$(SRC_DIR)/realtime.cpp \
	$(SRC_DIR)/sandbox.cpp \
	$(SRC_DIR)/scanner.cpp \
	$(SRC_DIR)/settings.cpp \
	$(SRC_DIR)/sysdir_monitor.cpp \
	$(SRC_DIR)/telemetry.cpp \
	$(SRC_DIR)/tools.cpp \
	$(SRC_DIR)/util.cpp \
	$(SRC_DIR)/yara.cpp

TESTS = \
	test_engine \
	test_hash_db \
	test_app_state \
	test_settings \
	test_integrity \
	test_tools \
	test_fortifier \
	test_network \
	test_quarantine \
	test_password \
	test_realtime \
	test_telemetry \
	test_hardening_survey \
	test_yara \
	test_sandbox \
	test_pe_parser \
	test_filename_analyzer \
	test_pup_scanner \
	test_cache_cleaner \
	test_sysdir_monitor

.PHONY: all clean test

all: $(addprefix $(BUILD_DIR)/,$(TESTS))
	@echo "Build complete. Run 'make test' to execute tests."

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%: %.cpp test_framework.h $(CORE) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ $< $(CORE) $(LDFLAGS)

test: all
	@echo "=========================================="
	@echo "  SentinelXP Automated Test Suite"
	@echo "=========================================="
	@fail=0; \
	for t in $(TESTS); do \
		echo ""; \
		echo "--- Running $$t ---"; \
		./$(BUILD_DIR)/$$t || fail=1; \
	done; \
	echo ""; \
	echo "=========================================="; \
	if [ $$fail -eq 0 ]; then \
		echo "  ALL TEST SUITES PASSED"; \
	else \
		echo "  SOME TEST SUITES FAILED"; \
		exit 1; \
	fi; \
	echo "=========================================="

clean:
	rm -rf $(BUILD_DIR)
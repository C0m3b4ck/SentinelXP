# SentinelXP Automated Tests
# Compiles and runs unit tests for non-GUI modules on the host system

CXX ?= g++
CXXFLAGS = -std=c++98 -Wall -Wextra -O2 -I../src/gui
LDFLAGS = -lpthread -lssl -lcrypto

BUILD_DIR = build
SRC_DIR = ../src/gui

# Source files (non-GUI modules only)
SOURCES = \
	$(SRC_DIR)/app_state.cpp \
	$(SRC_DIR)/settings.cpp \
	$(SRC_DIR)/hash_db.cpp \
	$(SRC_DIR)/scanner.cpp \
	$(SRC_DIR)/realtime.cpp \
	$(SRC_DIR)/network.cpp \
	$(SRC_DIR)/fortifier.cpp \
	$(SRC_DIR)/integrity.cpp \
	$(SRC_DIR)/quarantine.cpp \
	$(SRC_DIR)/tools.cpp

# Test files
TESTS = \
	test_hash_db \
	test_app_state \
	test_settings \
	test_integrity \
	test_tools \
	test_fortifier \
	test_network \
	test_quarantine \
	test_password \
	test_realtime

.PHONY: all clean test

all: $(addprefix $(BUILD_DIR)/,$(TESTS))
	@echo "Build complete. Run 'make test' to execute tests."

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/test_hash_db: test_hash_db.cpp test_framework.h $(SOURCES) | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_hash_db.cpp $(SOURCES) $(LDFLAGS)

$(BUILD_DIR)/test_app_state: test_app_state.cpp test_framework.h $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_app_state.cpp $(SRC_DIR)/app_state.cpp

$(BUILD_DIR)/test_settings: test_settings.cpp test_framework.h $(SRC_DIR)/settings.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_settings.cpp $(SRC_DIR)/settings.cpp $(SRC_DIR)/app_state.cpp

$(BUILD_DIR)/test_integrity: test_integrity.cpp test_framework.h $(SRC_DIR)/integrity.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_integrity.cpp $(SRC_DIR)/integrity.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp $(LDFLAGS)

$(BUILD_DIR)/test_tools: test_tools.cpp test_framework.h $(SRC_DIR)/tools.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_tools.cpp $(SRC_DIR)/tools.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp $(LDFLAGS)

$(BUILD_DIR)/test_fortifier: test_fortifier.cpp test_framework.h $(SRC_DIR)/fortifier.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_fortifier.cpp $(SRC_DIR)/fortifier.cpp $(SRC_DIR)/app_state.cpp

$(BUILD_DIR)/test_network: test_network.cpp test_framework.h $(SRC_DIR)/network.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_network.cpp $(SRC_DIR)/network.cpp $(SRC_DIR)/app_state.cpp $(LDFLAGS)

$(BUILD_DIR)/test_quarantine: test_quarantine.cpp test_framework.h $(SRC_DIR)/quarantine.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_quarantine.cpp $(SRC_DIR)/quarantine.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp $(LDFLAGS)

$(BUILD_DIR)/test_password: test_password.cpp test_framework.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_password.cpp

$(BUILD_DIR)/test_realtime: test_realtime.cpp test_framework.h $(SRC_DIR)/realtime.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ test_realtime.cpp $(SRC_DIR)/realtime.cpp $(SRC_DIR)/hash_db.cpp $(SRC_DIR)/app_state.cpp $(LDFLAGS)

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

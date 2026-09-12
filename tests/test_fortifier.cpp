#include "test_framework.h"
#include "../src/gui/fortifier.h"
#include <cstdio>

TEST(fortifier_default_rules) {
    AppState state;
    Fortifier fortifier(state);
    std::vector<PortRule> rules = fortifier.get_rules();
    ASSERT_TRUE(rules.size() > 0);
}

TEST(fortifier_blocks_common_ports) {
    AppState state;
    Fortifier fortifier(state);
    ASSERT_TRUE(fortifier.is_port_blocked(135));
    ASSERT_TRUE(fortifier.is_port_blocked(137));
    ASSERT_TRUE(fortifier.is_port_blocked(139));
    ASSERT_TRUE(fortifier.is_port_blocked(445));
    ASSERT_TRUE(fortifier.is_port_blocked(4444));
    ASSERT_TRUE(fortifier.is_port_blocked(5555));
    ASSERT_TRUE(fortifier.is_port_blocked(6666));
    ASSERT_TRUE(fortifier.is_port_blocked(27374));
    ASSERT_TRUE(fortifier.is_port_blocked(12345));
    ASSERT_TRUE(fortifier.is_port_blocked(31337));
}

TEST(fortifier_does_not_block_rdp_by_default) {
    AppState state;
    Fortifier fortifier(state);
    ASSERT_FALSE(fortifier.is_port_blocked(3389));
}

TEST(fortifier_exploit_rules) {
    AppState state;
    Fortifier fortifier(state);
    std::vector<ExploitRule> exploits = fortifier.get_exploit_status();
    ASSERT_TRUE(exploits.size() > 0);
    bool found_eternalblue = false;
    bool found_ms08_067 = false;
    for (size_t i = 0; i < exploits.size(); i++) {
        if (exploits[i].name == "MS17-010") found_eternalblue = true;
        if (exploits[i].name == "MS08-067") found_ms08_067 = true;
    }
    ASSERT_TRUE(found_eternalblue);
    ASSERT_TRUE(found_ms08_067);
}

TEST(fortifier_save_and_load_rules) {
    const char* path = "/tmp/sentinelxp_test_fortifier.rules";
    {
        AppState state;
        Fortifier fortifier(state);
        ASSERT_TRUE(fortifier.save_rules(path));
    }
    {
        AppState state;
        Fortifier fortifier(state);
        ASSERT_TRUE(fortifier.load_rules(path));
        std::vector<PortRule> rules = fortifier.get_rules();
        ASSERT_TRUE(rules.size() > 0);
    }
    std::remove(path);
}

TEST(fortifier_load_nonexistent) {
    AppState state;
    Fortifier fortifier(state);
    bool loaded = fortifier.load_rules("/nonexistent/path.rules");
    ASSERT_FALSE(loaded);
}

RUN_ALL_TESTS()

#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>

typedef void (*TestFunc)();

struct TestCase {
    std::string name;
    TestFunc func;
};

static std::vector<TestCase>& get_tests() {
    static std::vector<TestCase> tests;
    return tests;
}

static int& get_passed() {
    static int passed = 0;
    return passed;
}

static int& get_failed() {
    static int failed = 0;
    return failed;
}

struct TestRegistrar {
    TestRegistrar(const char* name, TestFunc func) {
        TestCase tc;
        tc.name = name;
        tc.func = func;
        get_tests().push_back(tc);
    }
};

#define TEST(name) \
    void test_##name(); \
    static TestRegistrar reg_##name(#name, test_##name); \
    void test_##name()

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        std::cerr << "  FAIL: " << #cond << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_FALSE(cond) do { \
    if ((cond)) { \
        std::cerr << "  FAIL: !" << #cond << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_EQ(a, b) do { \
    if ((a) != (b)) { \
        std::cerr << "  FAIL: " << #a << " == " << #b << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        std::cerr << "    got: " << (a) << std::endl; \
        std::cerr << "    expected: " << (b) << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_NE(a, b) do { \
    if ((a) == (b)) { \
        std::cerr << "  FAIL: " << #a << " != " << #b << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_STREQ(a, b) do { \
    if (std::string(a) != std::string(b)) { \
        std::cerr << "  FAIL: " << #a << " == " << #b << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        std::cerr << "    got: \"" << (a) << "\"" << std::endl; \
        std::cerr << "    expected: \"" << (b) << "\"" << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_GT(a, b) do { \
    if ((a) <= (b)) { \
        std::cerr << "  FAIL: " << #a << " > " << #b << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_GE(a, b) do { \
    if ((a) < (b)) { \
        std::cerr << "  FAIL: " << #a << " >= " << #b << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define ASSERT_LE(a, b) do { \
    if ((a) > (b)) { \
        std::cerr << "  FAIL: " << #a << " <= " << #b << " at " << __FILE__ << ":" << __LINE__ << std::endl; \
        get_failed()++; \
        return; \
    } \
} while(0)

#define RUN_ALL_TESTS() \
    int main() { \
        std::vector<TestCase>& tests = get_tests(); \
        std::cout << "Running " << tests.size() << " tests..." << std::endl; \
        int passed = 0; \
        int failed = 0; \
        for (size_t i = 0; i < tests.size(); i++) { \
            std::cout << "  [" << (i+1) << "/" << tests.size() << "] " << tests[i].name << "... "; \
            int before = get_failed(); \
            tests[i].func(); \
            if (get_failed() == before) { \
                std::cout << "OK" << std::endl; \
                passed++; \
            } else { \
                failed++; \
            } \
        } \
        std::cout << std::endl; \
        std::cout << "Results: " << passed << " passed, " << failed << " failed out of " << tests.size() << std::endl; \
        return failed > 0 ? 1 : 0; \
    }

#endif

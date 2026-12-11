// SPDX-License-Identifier: Apache-2.0
// Minimal self-contained test harness: TEST_CASE / CHECK / REQUIRE.
// Usage: `test_binary [substring-filter]`. Exit code = number of failed cases (capped).
#pragma once

#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace nova_test {

struct Case { const char* name; std::function<void()> fn; };
inline std::vector<Case>& registry() { static std::vector<Case> r; return r; }
inline int& failures() { static int f = 0; return f; }
inline int& checks() { static int c = 0; return c; }
struct Registrar { Registrar(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); } };
struct RequireFailed {};

template <typename T>
std::string show(const T& v) {
    if constexpr (std::is_same_v<T, bool>) return v ? "true" : "false";
    else if constexpr (std::is_enum_v<T>) return std::to_string(static_cast<long long>(v));
    else { std::ostringstream os; os << v; return os.str(); }
}

inline void report(bool ok, const char* expr, const char* file, int line, const std::string& extra = {}) {
    ++checks();
    if (!ok) {
        ++failures();
        std::fprintf(stderr, "  FAIL %s:%d: %s %s\n", file, line, expr, extra.c_str());
    }
}

inline int run(int argc, char** argv) {
    std::string filter = argc > 1 ? argv[1] : "";
    int failed_cases = 0, ran = 0;
    for (auto& c : registry()) {
        if (!filter.empty() && std::string(c.name).find(filter) == std::string::npos) continue;
        ++ran;
        int before = failures();
        std::fprintf(stderr, "[ RUN  ] %s\n", c.name);
        try {
            c.fn();
        } catch (const RequireFailed&) {
        } catch (const std::exception& e) {
            ++failures();
            std::fprintf(stderr, "  FAIL uncaught exception: %s\n", e.what());
        }
        bool ok = failures() == before;
        if (!ok) ++failed_cases;
        std::fprintf(stderr, "[ %s ] %s\n", ok ? " OK " : "FAIL", c.name);
    }
    std::fprintf(stderr, "%d test cases, %d failed, %d checks\n", ran, failed_cases, checks());
    if (ran == 0) return 1;
    return failed_cases > 100 ? 100 : failed_cases;
}

}  // namespace nova_test

#define NOVA_TEST_CAT2(a, b) a##b
#define NOVA_TEST_CAT(a, b) NOVA_TEST_CAT2(a, b)
#define TEST_CASE(name)                                                                       \
    static void NOVA_TEST_CAT(test_fn_, name)();                                              \
    static ::nova_test::Registrar NOVA_TEST_CAT(test_reg_, name)(#name, NOVA_TEST_CAT(test_fn_, name)); \
    static void NOVA_TEST_CAT(test_fn_, name)()

#define CHECK(expr) ::nova_test::report(static_cast<bool>(expr), #expr, __FILE__, __LINE__)
#define CHECK_EQ(a, b)                                                                                     \
    do {                                                                                                   \
        auto&& nova_a_ = (a);                                                                              \
        auto&& nova_b_ = (b);                                                                              \
        bool nova_ok_ = nova_a_ == nova_b_;                                                                \
        ::nova_test::report(nova_ok_, #a " == " #b, __FILE__, __LINE__,                                    \
                            nova_ok_ ? std::string() : "(" + ::nova_test::show(nova_a_) + " vs " + ::nova_test::show(nova_b_) + ")"); \
    } while (0)
#define REQUIRE(expr)                                                            \
    do {                                                                         \
        bool nova_ok_ = static_cast<bool>(expr);                                 \
        ::nova_test::report(nova_ok_, #expr, __FILE__, __LINE__);                \
        if (!nova_ok_) throw ::nova_test::RequireFailed{};                       \
    } while (0)

#define NOVA_TEST_MAIN() \
    int main(int argc, char** argv) { return ::nova_test::run(argc, argv); }

#include "sentinel/sentinel.h"
#include "test_framework.h"

#include <cstdio>
#include <fstream>

/*
 * Engine facade smoke tests.
 *
 * These prove the "one API for every front-end" promise: a program that only
 * includes sentinel/sentinel.h can initialise the engine, feed it EICAR
 * samples, drive the quarantine, ask the hardening survey and read telemetry
 * counters - all with plain std::string / std::vector data.
 *
 * Note: init() materialises the runtime layout (<exe>/settings, data, logs,
 * quarantine) under the test binary's build directory.  That is exactly what
 * the CLI/GUI will do next to their own executable.
 */

/* Canonical EICAR test string (safe, inert). */
static const char k_eicar_content[] =
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

static std::string make_tmpfile(const char* tag, const std::string& content) {
    std::string path = Platform::join(Platform::temp_dir(),
                                      std::string("sxp_engine_") + tag + "_" +
                                      Str::random_hex(4) + ".txt");
    std::ofstream f(path.c_str(), std::ios::binary);
    f << content;
    f.close();
    return path;
}

TEST(identity_constants) {
    ASSERT_TRUE(SentinelEngine::version() == "0.3.0");
    ASSERT_TRUE(!SentinelEngine::codename().empty());
    ASSERT_TRUE(!SentinelEngine::platform_name().empty());
    ASSERT_TRUE(SentinelEngine::codename() == "Detection");
}

TEST(init_sets_runtime_layout) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());
    ASSERT_TRUE(e.initialized());

    const AppState& s = e.state();
    ASSERT_TRUE(!s.settings_path.empty());
    ASSERT_TRUE(Str::contains(s.settings_path, "settings.ini"));
    ASSERT_TRUE(!s.quarantine_dir.empty());
    ASSERT_TRUE(!s.log_path.empty());
    ASSERT_TRUE(!s.hash_db_path.empty());
}

TEST(builtin_hash_db_loaded) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());
    /* Exactly the one built-in EICAR entry.  The empty-file hash must NOT be
       seeded: it would flag every 0-byte file on disk as a threat. */
    ASSERT_EQ(1, e.hash_db().count());
}

TEST(builtin_eicar_detected) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());

    std::string clean_path = make_tmpfile("clean", "this is not malware\n");
    ScanResult r;
    ASSERT_FALSE(e.check_file(clean_path, r));      /* clean -> no threat */
    ASSERT_TRUE(!r.hash.empty());                    /* but the file WAS read */
    ASSERT_FALSE(r.is_threat);
    Platform::delete_file(clean_path);

    std::string bad_path = make_tmpfile("eicar", k_eicar_content);
    ASSERT_TRUE(e.check_file(bad_path, r));          /* threat -> returns true */
    ASSERT_TRUE(r.is_threat);
    ASSERT_TRUE(Str::contains(r.threat_name, "EICAR"));
    Platform::delete_file(bad_path);
}

TEST(hash_helper_matches_scanner_hash) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());

    std::string path = make_tmpfile("hash", k_eicar_content);
    std::string sha = HashDatabase::compute_sha256_file(path);
    ASSERT_TRUE(!sha.empty());
    ASSERT_EQ(std::string("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"), sha);

    HashEntry entry;
    ASSERT_TRUE(e.hash_db().lookup(sha, "", entry));
    ASSERT_TRUE(Str::contains(entry.name, "EICAR"));
    Platform::delete_file(path);
}

TEST(quarantine_roundtrip) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());

    std::string path = make_tmpfile("quar", k_eicar_content);
    ASSERT_TRUE(e.quarantine_file(path, "EICAR-Test-File"));
    ASSERT_EQ(1u, e.quarantine_list().size());

    ASSERT_TRUE(e.quarantine_restore(0));
    ASSERT_EQ(0u, e.quarantine_list().size());
    ASSERT_TRUE(Platform::exists(path));   /* restored to the original place */

    Platform::delete_file(path);
}

TEST(hardening_report_empty_without_answers) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());

    HardeningReport rep = e.hardening_report();
    ASSERT_EQ(0, rep.questions_answered);
    ASSERT_GT(rep.questions_total, 0);
    ASSERT_TRUE(rep.services.empty());
    ASSERT_TRUE(rep.ports_to_block.empty());

    /* Dry-run apply of the empty plan must be a no-op that still reports a plan. */
    ApplyResult res = e.hardening_apply(rep, true);
    ASSERT_EQ(0, res.services_disabled);
    ASSERT_EQ(0, res.ports_blocked);
    ASSERT_EQ(0, res.failures);
}

TEST(telemetry_local_counters) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());

    e.telemetry().begin_session();
    e.telemetry().record_scan("test_surface", 12, 0);
    TelemetrySnapshot snap = e.telemetry().snapshot();
    ASSERT_GT(snap.counters.total_events, 0);
    ASSERT_TRUE(e.telemetry().enabled());
}

TEST(save_settings_and_status) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());
    ASSERT_TRUE(e.save_settings());

    std::string status = e.status_summary();
    ASSERT_TRUE(Str::contains(status, "SentinelXP"));
    ASSERT_TRUE(Str::contains(status, "Quarantine"));
    ASSERT_TRUE(Str::contains(status, "Telemetry"));
}

TEST(shutdown_then_reinit) {
    SentinelEngine e;
    ASSERT_TRUE(e.init());
    e.shutdown();
    ASSERT_FALSE(e.initialized());
    ASSERT_TRUE(e.init());
    ASSERT_TRUE(e.initialized());
}

RUN_ALL_TESTS()
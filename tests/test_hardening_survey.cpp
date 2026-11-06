#include "sentinel/hardening_survey.h"
#include "sentinel/util.h"
#include "test_framework.h"

#include <cstdio>
#include <fstream>

static const char* CONF = "hardening_test.conf";

static void cleanup() {
    std::remove(CONF);
}

TEST(questionnaire_is_plain_language) {
    HardeningSurvey s;
    ASSERT_GE(s.question_count(), 10);

    const SurveyQuestion* q = HardeningSurvey::find_question("printer");
    ASSERT_TRUE(q != NULL);
    ASSERT_EQ(std::string("printer"), q->id);
    /* The question must be human language, not "disable Spooler service". */
    ASSERT_TRUE(Str::contains(q->question, "printer"));
    ASSERT_FALSE(Str::contains(q->question, "Spooler"));

    ASSERT_TRUE(HardeningSurvey::find_question("file_sharing") != NULL);
    ASSERT_TRUE(HardeningSurvey::find_question("nonexistent") == NULL);
}

TEST(no_answer_recommends_service) {
    HardeningSurvey s;
    s.set_answer("printer", false);
    HardeningReport r = s.build_report();

    ASSERT_EQ(1, r.questions_answered);
    ASSERT_EQ(r.questions_total, s.question_count());
    ASSERT_EQ(1u, r.services.size());
    ASSERT_EQ(std::string("Spooler"), r.services[0].service_name);
    ASSERT_TRUE(r.services[0].disable);
    ASSERT_FALSE(r.services[0].is_critical);
    ASSERT_TRUE(Str::contains(r.services[0].why, "printer"));
    ASSERT_EQ(0u, r.ports_to_block.size());
    ASSERT_EQ(0u, r.critical_refused.size());
}

TEST(yes_answer_recommends_nothing) {
    HardeningSurvey s;
    s.set_answer("printer", true);
    HardeningReport r = s.build_report();
    ASSERT_EQ(1, r.questions_answered);
    ASSERT_EQ(0u, r.services.size());
    ASSERT_EQ(0u, r.ports_to_block.size());
}

TEST(file_sharing_maps_services_and_ports) {
    HardeningSurvey s;
    s.set_answer("file_sharing", false);
    HardeningReport r = s.build_report();

    bool has_lanman = false, has_netbt = false;
    for (size_t i = 0; i < r.services.size(); i++) {
        if (r.services[i].service_name == "lanmanserver") has_lanman = true;
        if (r.services[i].service_name == "NetBT") has_netbt = true;
    }
    ASSERT_TRUE(has_lanman);
    ASSERT_TRUE(has_netbt);

    bool has_139 = false, has_445 = false;
    for (size_t i = 0; i < r.ports_to_block.size(); i++) {
        if (r.ports_to_block[i].port == 139) has_139 = true;
        if (r.ports_to_block[i].port == 445) has_445 = true;
        ASSERT_TRUE(r.ports_to_block[i].block);
        ASSERT_TRUE(r.ports_to_block[i].enabled);
    }
    ASSERT_TRUE(has_139);
    ASSERT_TRUE(has_445);
}

TEST(unanswered_changes_nothing) {
    HardeningSurvey s;
    HardeningReport r = s.build_report();
    ASSERT_EQ(0, r.questions_answered);
    ASSERT_EQ(s.question_count(), r.questions_total);
    ASSERT_EQ(0u, r.services.size());
    ASSERT_EQ(0u, r.ports_to_block.size());
    ASSERT_EQ(0u, r.critical_refused.size());
}

TEST(answers_persist) {
    cleanup();
    HardeningSurvey a;
    a.set_answer("printer", false);
    a.set_answer("remote_desktop", true);
    a.set_answer("telnet", false);
    ASSERT_TRUE(a.save_answers(CONF));

    HardeningSurvey b;
    ASSERT_TRUE(b.load_answers(CONF));
    bool use = true;
    ASSERT_TRUE(b.get_answer("printer", use));
    ASSERT_FALSE(use);
    ASSERT_TRUE(b.get_answer("remote_desktop", use));
    ASSERT_TRUE(use);
    ASSERT_TRUE(b.get_answer("telnet", use));
    ASSERT_FALSE(use);

    std::vector<std::string> ids = b.answered_ids();
    ASSERT_EQ(3u, ids.size());

    HardeningReport r = b.build_report();
    ASSERT_EQ(3, r.questions_answered);
    ASSERT_EQ(2u, r.services.size());   /* printer + telnet, not remote_desktop */
    cleanup();
}

TEST(unknown_answers_are_ignored) {
    cleanup();
    HardeningSurvey s;
    s.set_answer("not_a_question", true);   /* quietly ignored */
    ASSERT_EQ(0u, s.answered_ids().size());
    s.set_answer("printer", false);
    ASSERT_EQ(1u, s.answered_ids().size());

    /* A conf file with junk lines and unknown ids must not corrupt the state. */
    {
        std::ofstream f(CONF);
        f << "# comment\n"
          << "\n"
          << "printer=no\n"
          << "old_question=yes\n"
          << "garbage line without equals\n";
    }
    ASSERT_TRUE(s.load_answers(CONF));
    bool use = false;
    ASSERT_TRUE(s.get_answer("printer", use));
    ASSERT_FALSE(use);
    ASSERT_EQ(1u, s.answered_ids().size());
    cleanup();
}

TEST(critical_services_protected) {
    ASSERT_TRUE(HardeningSurvey::is_critical_service("RpcSs"));
    ASSERT_TRUE(HardeningSurvey::is_critical_service("EventLog"));
    ASSERT_TRUE(HardeningSurvey::is_critical_service("rpcss"));   /* case-insensitive */
    ASSERT_TRUE(HardeningSurvey::is_critical_service("SamSs"));
    ASSERT_FALSE(HardeningSurvey::is_critical_service("Spooler"));
    ASSERT_FALSE(HardeningSurvey::is_critical_service("TlntSvr"));
    ASSERT_FALSE(HardeningSurvey::is_critical_service(""));
}

TEST(dry_run_changes_nothing) {
    AppState st;
    Fortifier fort(st);
    HardeningSurvey s;
    s.set_answer("printer", false);
    s.set_answer("file_sharing", false);
    HardeningReport r = s.build_report();

    ApplyResult res = s.apply(r, true, &fort);
    ASSERT_EQ(3, res.services_would_disable);   /* Spooler + lanmanserver + NetBT */
    ASSERT_EQ(2, res.ports_would_block);        /* 139 + 445 */
    ASSERT_EQ(0, res.services_disabled);
    ASSERT_EQ(0, res.ports_blocked);
    ASSERT_EQ(0, res.failures);
    ASSERT_EQ(0u, res.errors.size());
}

TEST(apply_service_control_unsupported_on_posix) {
    AppState st;
    Fortifier fort(st);
    HardeningSurvey s;
    s.set_answer("printer", false);
    HardeningReport r = s.build_report();

    ApplyResult res = s.apply(r, false, NULL);   /* would change: no fortifier */
    ASSERT_EQ(1, res.services_would_disable);
    ASSERT_EQ(0, res.services_disabled);
    ASSERT_GE(res.failures, 1);
    ASSERT_GE(res.errors.size(), 1u);
    ASSERT_TRUE(Str::contains(res.errors[0], "not supported"));
}

TEST(survey_mapped_services_on_posix_is_empty) {
    HardeningSurvey s;
    std::vector<LocalServiceState> svcs = s.survey_mapped_services();
    ASSERT_EQ(0u, svcs.size());
}

TEST(telnet_question_consistent) {
    const SurveyQuestion* q = HardeningSurvey::find_question("telnet");
    ASSERT_TRUE(q != NULL);
    ASSERT_EQ(1u, q->ports.size());
    ASSERT_EQ(23, q->ports[0]);
    ASSERT_EQ(1u, q->services.size());
    ASSERT_EQ(std::string("TlntSvr"), q->services[0].service_name);
}

RUN_ALL_TESTS()
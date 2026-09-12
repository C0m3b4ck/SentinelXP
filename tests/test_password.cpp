#include "test_framework.h"
#include <cmath>
#include <cstring>
#include <string>

static int count_upper(const char* s) { int n=0; while(*s){if(*s>='A'&&*s<='Z')n++;s++;} return n; }
static int count_lower(const char* s) { int n=0; while(*s){if(*s>='a'&&*s<='z')n++;s++;} return n; }
static int count_digits(const char* s) { int n=0; while(*s){if(*s>='0'&&*s<='9')n++;s++;} return n; }
static int count_special(const char* s) { int n=0; while(*s){if(!(*s>='A'&&*s<='Z')&&!(*s>='a'&&*s<='z')&&!(*s>='0'&&*s<='9')&&*s!=' ')n++;s++;} return n; }

static int calc_password_score(const char* pw) {
    int len = (int)strlen(pw);
    if (len == 0) return 0;
    int score = 0;
    int upper = count_upper(pw);
    int lower = count_lower(pw);
    int digits = count_digits(pw);
    int special = count_special(pw);
    if (len >= 8) score += 20;
    if (len >= 12) score += 15;
    if (len >= 16) score += 10;
    if (len >= 20) score += 10;
    if (upper > 0) score += 10;
    if (lower > 0) score += 10;
    if (digits > 0) score += 10;
    if (special > 0) score += 15;
    int classes = 0;
    if (upper > 0) classes++;
    if (lower > 0) classes++;
    if (digits > 0) classes++;
    if (special > 0) classes++;
    if (classes >= 3) score += 10;
    if (score > 100) score = 100;
    return score;
}

static const char* strength_label(int score) {
    if (score == 0) return "";
    if (score < 25) return "Very Weak";
    if (score < 50) return "Weak";
    if (score < 70) return "Fair";
    if (score < 85) return "Strong";
    return "Very Strong";
}

TEST(password_empty_score) {
    ASSERT_EQ(calc_password_score(""), 0);
}

TEST(password_very_weak) {
    int score = calc_password_score("a");
    ASSERT_TRUE(score > 0);
    ASSERT_TRUE(score < 25);
    ASSERT_STREQ(strength_label(score), "Very Weak");
}

TEST(password_weak) {
    int score = calc_password_score("abcdefgh");
    ASSERT_TRUE(score >= 25);
    ASSERT_TRUE(score < 50);
    ASSERT_STREQ(strength_label(score), "Weak");
}

TEST(password_fair) {
    int score = calc_password_score("Abcdefgh1");
    ASSERT_TRUE(score >= 50);
    ASSERT_TRUE(score < 70);
    ASSERT_STREQ(strength_label(score), "Fair");
}

TEST(password_strong) {
    int score = calc_password_score("Abcdef12!");
    ASSERT_TRUE(score >= 70);
    ASSERT_TRUE(score < 85);
    ASSERT_STREQ(strength_label(score), "Strong");
}

TEST(password_very_strong) {
    int score = calc_password_score("MyP@ssw0rd!2024#Xy");
    ASSERT_TRUE(score >= 85);
    ASSERT_STREQ(strength_label(score), "Very Strong");
}

TEST(password_all_uppercase) {
    ASSERT_TRUE(count_upper("ABCDEFG") == 7);
    ASSERT_TRUE(count_lower("ABCDEFG") == 0);
    ASSERT_TRUE(count_digits("ABCDEFG") == 0);
    ASSERT_TRUE(count_special("ABCDEFG") == 0);
}

TEST(password_all_lowercase) {
    ASSERT_TRUE(count_upper("abcdefg") == 0);
    ASSERT_TRUE(count_lower("abcdefg") == 7);
    ASSERT_TRUE(count_digits("abcdefg") == 0);
    ASSERT_TRUE(count_special("abcdefg") == 0);
}

TEST(password_all_digits) {
    ASSERT_TRUE(count_upper("12345") == 0);
    ASSERT_TRUE(count_lower("12345") == 0);
    ASSERT_TRUE(count_digits("12345") == 5);
    ASSERT_TRUE(count_special("12345") == 0);
}

TEST(password_all_special) {
    ASSERT_TRUE(count_special("!@#$%^") == 6);
    ASSERT_TRUE(count_upper("!@#$%^") == 0);
    ASSERT_TRUE(count_lower("!@#$%^") == 0);
    ASSERT_TRUE(count_digits("!@#$%^") == 0);
}

TEST(password_mixed) {
    ASSERT_TRUE(count_upper("aB1!") == 1);
    ASSERT_TRUE(count_lower("aB1!") == 1);
    ASSERT_TRUE(count_digits("aB1!") == 1);
    ASSERT_TRUE(count_special("aB1!") == 1);
}

TEST(password_length_bonus) {
    int short_score = calc_password_score("abc");
    int med_score = calc_password_score("abcdefgh");
    int long_score = calc_password_score("abcdefghijklmnop");
    ASSERT_TRUE(med_score > short_score);
    ASSERT_TRUE(long_score > med_score);
}

TEST(password_special_bonus) {
    int no_special = calc_password_score("abcdefg1");
    int with_special = calc_password_score("abcdefg1!");
    ASSERT_TRUE(with_special > no_special);
}

TEST(password_diversity_bonus) {
    int two_classes = calc_password_score("abcdefgh");
    int three_classes = calc_password_score("abcde1gh");
    ASSERT_TRUE(three_classes > two_classes);
}

RUN_ALL_TESTS()

#include "sentinel/yara.h"
#include "sentinel/util.h"
#include "sentinel/platform.h"
#include "sentinel/logger.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>

/* ------------------------------------------------------------------ */
/* internal types                                                      */
/* ------------------------------------------------------------------ */

enum {
    YC_OR = 1, YC_AND, YC_NOT, YC_STR, YC_ANY, YC_ALL, YC_NOF,
    YC_CMP, YC_TRUE, YC_FALSE
};

enum { YT_NUM = 0, YT_FILESIZE = 1 };

enum { YO_LT = 1, YO_GT, YO_LE, YO_GE, YO_EQ, YO_NE };

enum { YK_LITERAL = 0, YK_HEX = 1, YK_REGEX = 2 };

enum { YH_BYTE = 0, YH_WILD = 1, YH_NIBBLE = 2, YH_JUMP = 3 };

struct YaraHexTok {
    int type;
    unsigned char value;
    unsigned char mask;
    int minjump;
    int maxjump;
    YaraHexTok()
        : type(YH_BYTE), value(0), mask(0xFF), minjump(0), maxjump(0) {}
};

struct YaraPattern {
    std::string id;                 /* "$a" */
    int kind;                       /* YK_* */
    bool nocase;
    bool wide;
    bool ascii;
    bool fullword;
    std::string literal;            /* literal / regex body */
    std::vector<YaraHexTok> hex;
    YaraPattern()
        : kind(YK_LITERAL), nocase(false), wide(false),
          ascii(false), fullword(false) {}
};

struct YaraCondNode {
    int type;                       /* YC_* */
    int left;                       /* child index or -1 */
    int right;
    std::string str;                /* string id for YC_STR */
    int num;                        /* N for YC_NOF */
    int cmp;                        /* YO_* */
    int tk[2];                      /* term kinds */
    long long tv[2];                /* term values */
    YaraCondNode()
        : type(0), left(-1), right(-1), num(0), cmp(0) {
        tk[0] = tk[1] = 0;
        tv[0] = tv[1] = 0;
    }
};

struct YaraRule {
    std::string name;
    std::string description;
    std::string author;
    std::string tag;
    int severity;
    std::vector<YaraPattern> patterns;
    std::vector<YaraCondNode> cond;
    int cond_root;
    YaraRule() : severity(5), cond_root(-1) {}
};

struct YaraEngine::Impl {
    std::vector<YaraRule> rules;
    int max_rules;
    Impl() : max_rules(100000) {}
};

/* ------------------------------------------------------------------ */
/* lexical helpers                                                     */
/* ------------------------------------------------------------------ */

static bool yara_is_ident_char(char c) {
    return isalnum((unsigned char)c) != 0 || c == '_';
}

static bool yara_is_word_byte(unsigned char c) {
    return isalnum(c) != 0 || c == '_';
}

static std::string yara_lower(const std::string& s) {
    std::string r = s;
    for (size_t i = 0; i < r.size(); i++)
        r[i] = (char)tolower((unsigned char)r[i]);
    return r;
}

/* Remove line and block comments while leaving quoted strings alone. */
static std::string yara_strip_comments(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    bool in_str = false;
    for (size_t i = 0; i < in.size(); i++) {
        char c = in[i];
        if (in_str) {
            out += c;
            if (c == '\\' && i + 1 < in.size()) { out += in[i + 1]; i++; }
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; out += c; continue; }
        if (c == '/' && i + 1 < in.size() && in[i + 1] == '/') {
            while (i < in.size() && in[i] != '\n') i++;
            if (i < in.size()) out += '\n';
            continue;
        }
        if (c == '/' && i + 1 < in.size() && in[i + 1] == '*') {
            i += 2;
            while (i + 1 < in.size() && !(in[i] == '*' && in[i + 1] == '/')) i++;
            i++; /* skip '*'; loop skips '/' too */
            out += ' ';
            continue;
        }
        out += c;
    }
    return out;
}

/* Read a double-quoted string starting at s[i] == '"'; supports the common
   escapes.  Advances i past the closing quote. */
static bool yara_read_quoted(const std::string& s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    i++;
    out.clear();
    while (i < s.size()) {
        char c = s[i];
        if (c == '\\' && i + 1 < s.size()) {
            char n = s[i + 1];
            i += 2;
            switch (n) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case '0': out += '\0'; break;
                case '\\': out += '\\'; break;
                case '"': out += '"'; break;
                case 'x':
                    if (i + 1 < s.size() &&
                        isxdigit((unsigned char)s[i]) &&
                        isxdigit((unsigned char)s[i + 1])) {
                        std::string h = s.substr(i, 2);
                        out += (char)strtol(h.c_str(), NULL, 16);
                        i += 2;
                    }
                    break;
                default: out += n; break;
            }
            continue;
        }
        if (c == '"') { i++; return true; }
        out += c;
        i++;
    }
    return false;
}

/* Parse a hex string body starting at s[i] == '{'.  Advances past '}'. */
static bool yara_parse_hex(const std::string& s, size_t& i,
                           std::vector<YaraHexTok>& out) {
    if (i >= s.size() || s[i] != '{') return false;
    i++;
    while (i < s.size() && s[i] != '}') {
        char c = s[i];
        if (isspace((unsigned char)c)) { i++; continue; }
        if (c == '[') {
            i++;
            int a = 0, b = 0;
            bool has_a = false, has_b = false, dash = false;
            while (i < s.size() && s[i] != ']') {
                if (s[i] == '-') { dash = true; i++; continue; }
                if (isdigit((unsigned char)s[i])) {
                    if (!dash) { a = a * 10 + (s[i] - '0'); has_a = true; }
                    else       { b = b * 10 + (s[i] - '0'); has_b = true; }
                }
                i++;
            }
            if (i >= s.size()) return false;
            i++; /* ']' */
            if (!has_a) return false;
            YaraHexTok t;
            t.type = YH_JUMP;
            t.minjump = a;
            t.maxjump = has_b ? b : a;
            if (t.maxjump < t.minjump) { int tmp = t.minjump; t.minjump = t.maxjump; t.maxjump = tmp; }
            out.push_back(t);
            continue;
        }
        size_t start = i;
        while (i < s.size() && !isspace((unsigned char)s[i]) &&
               s[i] != '}' && s[i] != '[') i++;
        std::string tok = s.substr(start, i - start);
        if (tok.size() != 2) return false;
        char c0 = tok[0], c1 = tok[1];
        bool h0 = isxdigit((unsigned char)c0) != 0 || c0 == '?';
        bool h1 = isxdigit((unsigned char)c1) != 0 || c1 == '?';
        if (!h0 || !h1) return false;
        YaraHexTok t;
        if (c0 == '?' && c1 == '?') {
            t.type = YH_WILD;
        } else if (c0 == '?') {
            t.type = YH_NIBBLE;
            t.mask = 0x0F;
            t.value = (unsigned char)strtol(std::string(1, c1).c_str(), NULL, 16);
        } else if (c1 == '?') {
            t.type = YH_NIBBLE;
            t.mask = 0xF0;
            t.value = (unsigned char)(strtol(std::string(1, c0).c_str(), NULL, 16) << 4);
        } else {
            t.type = YH_BYTE;
            t.value = (unsigned char)strtol(tok.c_str(), NULL, 16);
        }
        out.push_back(t);
    }
    if (i >= s.size() || s[i] != '}') return false;
    i++; /* '}' */
    return true;
}

/* ------------------------------------------------------------------ */
/* rule body parsing                                                   */
/* ------------------------------------------------------------------ */

static size_t yara_find_section(const std::string& b, const char* key) {
    size_t klen = strlen(key);
    size_t i = 0;
    while (i + klen <= b.size()) {
        if (b[i] == '"') {
            i++;
            while (i < b.size()) {
                if (b[i] == '\\') { i += 2; continue; }
                if (b[i] == '"') { i++; break; }
                i++;
            }
            continue;
        }
        if (b.compare(i, klen, key) == 0) {
            bool lb = (i == 0) || !yara_is_ident_char(b[i - 1]);
            size_t j = i + klen;
            bool rb = (j >= b.size()) || !yara_is_ident_char(b[j]);
            if (lb && rb) return i;
        }
        i++;
    }
    return std::string::npos;
}

static void yara_parse_meta(const std::string& sec, YaraRule& r) {
    std::vector<std::string> lines = Str::split(sec, '\n');
    for (size_t li = 0; li < lines.size(); li++) {
        std::string line = Str::trim(lines[li]);
        if (line.empty()) continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = yara_lower(Str::trim(line.substr(0, eq)));
        std::string val = Str::trim(line.substr(eq + 1));
        if (val.size() >= 2 && val[0] == '"' && val[val.size() - 1] == '"')
            val = val.substr(1, val.size() - 2);
        if (key == "description")      r.description = val;
        else if (key == "author")      r.author = val;
        else if (key == "tag" || key == "tags") {
            if (r.tag.empty()) r.tag = val; else r.tag += " " + val;
        } else if (key == "severity") {
            r.severity = (int)Str::atol_(val);
        }
    }
    if (r.severity < 0) r.severity = 0;
    if (r.severity > 10) r.severity = 10;
}

static bool yara_parse_strings(const std::string& sec,
                               std::vector<YaraPattern>& out) {
    size_t i = 0;
    while (i < sec.size()) {
        while (i < sec.size() && isspace((unsigned char)sec[i])) i++;
        if (i >= sec.size()) break;
        if (sec[i] != '$') {
            while (i < sec.size() && sec[i] != '$' && sec[i] != '\n') i++;
            continue;
        }
        YaraPattern p;
        i++;
        size_t ns = i;
        while (i < sec.size() && yara_is_ident_char(sec[i])) i++;
        if (i == ns) {
            while (i < sec.size() && sec[i] != '\n') i++;
            continue;
        }
        p.id = "$" + sec.substr(ns, i - ns);
        while (i < sec.size() && isspace((unsigned char)sec[i])) i++;
        if (i >= sec.size() || sec[i] != '=') {
            SLOG_WARN("yara: malformed string entry " + p.id);
            while (i < sec.size() && sec[i] != '\n') i++;
            continue;
        }
        i++;
        while (i < sec.size() && (sec[i] == ' ' || sec[i] == '\t')) i++;

        bool ok = false;
        if (i < sec.size() && sec[i] == '"') {
            ok = yara_read_quoted(sec, i, p.literal);
            p.kind = YK_LITERAL;
        } else if (i < sec.size() && sec[i] == '{') {
            ok = yara_parse_hex(sec, i, p.hex);
            p.kind = YK_HEX;
        } else if (i < sec.size() && sec[i] == '/') {
            i++;
            std::string rx;
            bool closed = false;
            while (i < sec.size()) {
                char c = sec[i];
                if (c == '\\' && i + 1 < sec.size()) { rx += sec[i + 1]; i += 2; continue; }
                if (c == '/') { i++; closed = true; break; }
                if (c == '\n') break;
                rx += c;
                i++;
            }
            if (closed) {
                p.literal = rx;
                p.kind = YK_REGEX;
                while (i < sec.size() && (sec[i] == 'i' || sec[i] == 's' || sec[i] == 'm')) {
                    if (sec[i] == 'i') p.nocase = true;
                    i++;
                }
                ok = true;
            }
        }

        if (!ok) {
            SLOG_WARN("yara: bad value for " + p.id);
            while (i < sec.size() && sec[i] != '\n') i++;
            continue;
        }

        while (i < sec.size()) {
            while (i < sec.size() && (sec[i] == ' ' || sec[i] == '\t')) i++;
            if (i >= sec.size()) break;
            if (sec[i] == '\n') { i++; break; }
            if (sec[i] == '$') break;
            if (!yara_is_ident_char(sec[i])) break;
            size_t ms = i;
            while (i < sec.size() && yara_is_ident_char(sec[i])) i++;
            std::string mod = yara_lower(sec.substr(ms, i - ms));
            if (mod == "nocase")        p.nocase = true;
            else if (mod == "wide")     p.wide = true;
            else if (mod == "ascii")    p.ascii = true;
            else if (mod == "fullword") p.fullword = true;
            else SLOG_WARN("yara: unknown modifier '" + mod + "' for " + p.id);
        }
        out.push_back(p);
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* condition parsing                                                   */
/* ------------------------------------------------------------------ */

struct YaraCondParser {
    std::vector<std::string> toks;
    size_t pos;
    std::vector<YaraCondNode>* nodes;
    bool err;

    YaraCondParser() : pos(0), nodes(NULL), err(false) {}

    bool tokenize(const std::string& s) {
        size_t i = 0;
        while (i < s.size()) {
            char c = s[i];
            if (isspace((unsigned char)c)) { i++; continue; }
            if (c == '$') {
                size_t st = i;
                i++;
                while (i < s.size() && yara_is_ident_char(s[i])) i++;
                if (i == st + 1) return false;
                toks.push_back(s.substr(st, i - st));
                continue;
            }
            if (isalpha((unsigned char)c) || c == '_') {
                size_t st = i;
                while (i < s.size() && yara_is_ident_char(s[i])) i++;
                toks.push_back(s.substr(st, i - st));
                continue;
            }
            if (isdigit((unsigned char)c)) {
                size_t st = i;
                while (i < s.size() && isdigit((unsigned char)s[i])) i++;
                toks.push_back(s.substr(st, i - st));
                continue;
            }
            if (c == '<' || c == '>' || c == '=' || c == '!') {
                std::string op(1, c);
                if (i + 1 < s.size() && s[i + 1] == '=') { op += '='; i++; }
                toks.push_back(op);
                i++;
                continue;
            }
            if (c == '(' || c == ')') {
                toks.push_back(std::string(1, c));
                i++;
                continue;
            }
            return false;
        }
        return true;
    }

    std::string peek() const {
        return pos < toks.size() ? toks[pos] : std::string();
    }

    bool is_num(const std::string& t) const {
        if (t.empty()) return false;
        for (size_t i = 0; i < t.size(); i++)
            if (!isdigit((unsigned char)t[i])) return false;
        return true;
    }

    bool is_cmp(const std::string& t) const {
        return t == "<" || t == ">" || t == "<=" ||
               t == ">=" || t == "==" || t == "!=";
    }

    int cmp_code(const std::string& t) const {
        if (t == "<")  return YO_LT;
        if (t == ">")  return YO_GT;
        if (t == "<=") return YO_LE;
        if (t == ">=") return YO_GE;
        if (t == "==") return YO_EQ;
        return YO_NE;
    }

    int add_node(int type) {
        YaraCondNode n;
        n.type = type;
        nodes->push_back(n);
        return (int)nodes->size() - 1;
    }

    int parse() {
        int root = parse_or();
        if (!err && pos != toks.size()) err = true;
        return root;
    }

    int parse_or() {
        int l = parse_and();
        while (!err && pos < toks.size() && peek() == "or") {
            pos++;
            int r = parse_and();
            int n = add_node(YC_OR);
            (*nodes)[n].left = l;
            (*nodes)[n].right = r;
            l = n;
        }
        return l;
    }

    int parse_and() {
        int l = parse_not();
        while (!err && pos < toks.size() && peek() == "and") {
            pos++;
            int r = parse_not();
            int n = add_node(YC_AND);
            (*nodes)[n].left = l;
            (*nodes)[n].right = r;
            l = n;
        }
        return l;
    }

    int parse_not() {
        if (pos < toks.size() && peek() == "not") {
            pos++;
            int c = parse_not();
            int n = add_node(YC_NOT);
            (*nodes)[n].left = c;
            return n;
        }
        return parse_primary();
    }

    int parse_primary() {
        if (pos >= toks.size()) { err = true; return -1; }
        std::string tk = peek();

        if (tk == "(") {
            pos++;
            int e = parse_or();
            if (err || pos >= toks.size() || peek() != ")") { err = true; return -1; }
            pos++;
            return e;
        }
        if (tk[0] == '$') {
            pos++;
            int n = add_node(YC_STR);
            (*nodes)[n].str = tk;
            return n;
        }
        if (tk == "true")  { pos++; return add_node(YC_TRUE); }
        if (tk == "false") { pos++; return add_node(YC_FALSE); }

        if (tk == "any" || tk == "all" || tk == "none") {
            pos++;
            if (pos >= toks.size() || peek() != "of") { err = true; return -1; }
            pos++;
            if (pos >= toks.size() || peek() != "them") { err = true; return -1; }
            pos++;
            int n = add_node(tk == "any" ? YC_ANY : (tk == "all" ? YC_ALL : YC_NOF));
            if (tk == "none") (*nodes)[n].num = 0;
            return n;
        }

        if (tk == "filesize") {
            pos++;
            if (pos >= toks.size() || !is_cmp(peek())) { err = true; return -1; }
            std::string op = peek();
            pos++;
            std::string rhs = peek();
            int n = add_node(YC_CMP);
            (*nodes)[n].tk[0] = YT_FILESIZE;
            (*nodes)[n].cmp = cmp_code(op);
            if (is_num(rhs)) {
                (*nodes)[n].tk[1] = YT_NUM;
                (*nodes)[n].tv[1] = (long long)Str::atol_(rhs);
                pos++;
            } else if (rhs == "filesize") {
                (*nodes)[n].tk[1] = YT_FILESIZE;
                pos++;
            } else {
                err = true;
                return -1;
            }
            return n;
        }

        if (is_num(tk)) {
            pos++;
            /* "N of them" */
            if (pos < toks.size() && peek() == "of") {
                pos++;
                if (pos >= toks.size() || peek() != "them") { err = true; return -1; }
                pos++;
                int n = add_node(YC_NOF);
                (*nodes)[n].num = (int)Str::atol_(tk);
                return n;
            }
            /* numeric comparison, e.g. "100 < filesize" */
            if (pos < toks.size() && is_cmp(peek())) {
                std::string op = peek();
                pos++;
                std::string rhs = peek();
                int n = add_node(YC_CMP);
                (*nodes)[n].tk[0] = YT_NUM;
                (*nodes)[n].tv[0] = (long long)Str::atol_(tk);
                (*nodes)[n].cmp = cmp_code(op);
                if (rhs == "filesize") {
                    (*nodes)[n].tk[1] = YT_FILESIZE;
                    pos++;
                    return n;
                }
                if (is_num(rhs)) {
                    (*nodes)[n].tk[1] = YT_NUM;
                    (*nodes)[n].tv[1] = (long long)Str::atol_(rhs);
                    pos++;
                    return n;
                }
            }
        }

        err = true;
        return -1;
    }
};

static bool yara_eval_cond(const std::vector<YaraCondNode>& nodes, int idx,
                           const std::vector<YaraPattern>& pats,
                           const std::map<std::string, bool>& matched,
                           long long filesize) {
    if (idx < 0 || idx >= (int)nodes.size()) return false;
    const YaraCondNode& n = nodes[idx];
    switch (n.type) {
        case YC_OR:
            return yara_eval_cond(nodes, n.left, pats, matched, filesize) ||
                   yara_eval_cond(nodes, n.right, pats, matched, filesize);
        case YC_AND:
            return yara_eval_cond(nodes, n.left, pats, matched, filesize) &&
                   yara_eval_cond(nodes, n.right, pats, matched, filesize);
        case YC_NOT:
            return !yara_eval_cond(nodes, n.left, pats, matched, filesize);
        case YC_TRUE:  return true;
        case YC_FALSE: return false;
        case YC_STR: {
            std::map<std::string, bool>::const_iterator it = matched.find(n.str);
            return it != matched.end() && it->second;
        }
        case YC_ANY: {
            for (size_t i = 0; i < pats.size(); i++) {
                std::map<std::string, bool>::const_iterator it = matched.find(pats[i].id);
                if (it != matched.end() && it->second) return true;
            }
            return false;
        }
        case YC_ALL: {
            if (pats.empty()) return false;
            for (size_t i = 0; i < pats.size(); i++) {
                std::map<std::string, bool>::const_iterator it = matched.find(pats[i].id);
                if (it == matched.end() || !it->second) return false;
            }
            return true;
        }
        case YC_NOF: {
            int c = 0;
            for (size_t i = 0; i < pats.size(); i++) {
                std::map<std::string, bool>::const_iterator it = matched.find(pats[i].id);
                if (it != matched.end() && it->second) c++;
            }
            return c >= n.num;
        }
        case YC_CMP: {
            long long a = (n.tk[0] == YT_FILESIZE) ? filesize : n.tv[0];
            long long b = (n.tk[1] == YT_FILESIZE) ? filesize : n.tv[1];
            switch (n.cmp) {
                case YO_LT: return a < b;
                case YO_GT: return a > b;
                case YO_LE: return a <= b;
                case YO_GE: return a >= b;
                case YO_EQ: return a == b;
                case YO_NE: return a != b;
            }
            return false;
        }
        default: return false;
    }
}

static bool yara_parse_rule_body(const std::string& body, YaraRule& rule,
                                 const std::string& where) {
    size_t mp = yara_find_section(body, "meta:");
    size_t sp = yara_find_section(body, "strings:");
    size_t cp = yara_find_section(body, "condition:");

    if (cp == std::string::npos) {
        SLOG_WARN("yara: rule '" + rule.name + "' has no condition (" + where + ")");
        return false;
    }

    if (mp != std::string::npos) {
        size_t end = body.size();
        if (sp != std::string::npos && sp > mp && sp < end) end = sp;
        if (cp != std::string::npos && cp > mp && cp < end) end = cp;
        yara_parse_meta(body.substr(mp + 5, end - (mp + 5)), rule);
    }

    if (sp != std::string::npos) {
        size_t start = sp + 8;
        size_t end = (cp > sp) ? cp : body.size();
        if (start < end)
            yara_parse_strings(body.substr(start, end - start), rule.patterns);
    }

    {
        std::string cond = body.substr(cp + 10);
        YaraCondParser p;
        if (!p.tokenize(cond)) {
            SLOG_WARN("yara: bad condition tokens in rule '" + rule.name + "'");
            return false;
        }
        if (p.toks.empty()) {
            SLOG_WARN("yara: empty condition in rule '" + rule.name + "'");
            return false;
        }
        std::vector<YaraCondNode> nodes;
        p.nodes = &nodes;
        int root = p.parse();
        if (p.err || root < 0 || p.pos != p.toks.size()) {
            SLOG_WARN("yara: invalid condition in rule '" + rule.name + "'");
            return false;
        }
        rule.cond.swap(nodes);
        rule.cond_root = root;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* rule boundaries                                                     */
/* ------------------------------------------------------------------ */

static size_t yara_find_rule(const std::string& t, size_t from,
                             std::string& name, std::string& tags) {
    size_t i = from;
    while (i < t.size()) {
        if (t[i] == '"') {
            i++;
            while (i < t.size()) {
                if (t[i] == '\\') { i += 2; continue; }
                if (t[i] == '"') { i++; break; }
                i++;
            }
            continue;
        }
        if (t.compare(i, 4, "rule") == 0 &&
            (i == 0 || !yara_is_ident_char(t[i - 1])) &&
            (i + 4 >= t.size() || !yara_is_ident_char(t[i + 4]))) {
            size_t j = i + 4;
            while (j < t.size() && isspace((unsigned char)t[j])) j++;
            size_t ns = j;
            while (j < t.size() && yara_is_ident_char(t[j])) j++;
            if (j == ns) { i++; continue; }
            name = t.substr(ns, j - ns);
            tags.clear();
            while (j < t.size() && isspace((unsigned char)t[j])) j++;
            if (j < t.size() && t[j] == ':') {
                j++;
                while (j < t.size() && t[j] != '{') {
                    if (isspace((unsigned char)t[j])) { j++; continue; }
                    size_t ts = j;
                    while (j < t.size() && yara_is_ident_char(t[j])) j++;
                    if (j > ts) {
                        if (!tags.empty()) tags += " ";
                        tags += t.substr(ts, j - ts);
                    } else {
                        j++;
                    }
                }
            }
            while (j < t.size() && isspace((unsigned char)t[j])) j++;
            if (j < t.size() && t[j] == '{') return j;
            i++;
            continue;
        }
        i++;
    }
    return std::string::npos;
}

/* Extract the rule body between the brace at 'open' and its matching '}'. */
static bool yara_extract_body(const std::string& t, size_t open,
                              std::string& body, size_t& after) {
    int depth = 0;
    bool in_str = false;
    for (size_t i = open; i < t.size(); i++) {
        char c = t[i];
        if (in_str) {
            if (c == '\\') { i++; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '{') depth++;
        else if (c == '}') {
            depth--;
            if (depth == 0) {
                body = t.substr(open + 1, i - open - 1);
                after = i + 1;
                return true;
            }
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* byte searching                                                      */
/* ------------------------------------------------------------------ */

static std::string yara_widen(const std::string& s) {
    std::string r;
    r.reserve(s.size() * 2);
    for (size_t i = 0; i < s.size(); i++) {
        r += s[i];
        r += '\0';
    }
    return r;
}

static bool yara_find_literal(const unsigned char* data, size_t len,
                              const std::string& needle, bool nocase,
                              bool fullword) {
    if (needle.empty() || needle.size() > len) return false;
    size_t n = needle.size();
    for (size_t i = 0; i + n <= len; i++) {
        bool ok = true;
        for (size_t j = 0; j < n; j++) {
            unsigned char a = data[i + j];
            unsigned char b = (unsigned char)needle[j];
            if (nocase) {
                a = (unsigned char)tolower(a);
                b = (unsigned char)tolower(b);
            }
            if (a != b) { ok = false; break; }
        }
        if (!ok) continue;
        if (fullword) {
            if (i > 0 && yara_is_word_byte(data[i - 1])) continue;
            if (i + n < len && yara_is_word_byte(data[i + n])) continue;
        }
        return true;
    }
    return false;
}

static bool yara_hex_recur(const unsigned char* data, size_t len, size_t pos,
                           const std::vector<YaraHexTok>& toks, size_t ti) {
    if (ti == toks.size()) return true;
    const YaraHexTok& t = toks[ti];
    if (t.type == YH_BYTE) {
        if (pos >= len || data[pos] != t.value) return false;
        return yara_hex_recur(data, len, pos + 1, toks, ti + 1);
    }
    if (t.type == YH_WILD) {
        if (pos >= len) return false;
        return yara_hex_recur(data, len, pos + 1, toks, ti + 1);
    }
    if (t.type == YH_NIBBLE) {
        if (pos >= len || (data[pos] & t.mask) != t.value) return false;
        return yara_hex_recur(data, len, pos + 1, toks, ti + 1);
    }
    /* jump [min-max] */
    for (int k = t.minjump; k <= t.maxjump; k++) {
        if (pos + (size_t)k <= len &&
            yara_hex_recur(data, len, pos + (size_t)k, toks, ti + 1))
            return true;
    }
    return false;
}

static bool yara_hex_search(const unsigned char* data, size_t len,
                            const std::vector<YaraHexTok>& toks) {
    if (toks.empty()) return false;
    for (size_t i = 0; i <= len; i++) {
        if (yara_hex_recur(data, len, i, toks, 0)) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* public API                                                          */
/* ------------------------------------------------------------------ */

YaraEngine::YaraEngine() : impl_(new Impl()) {}

YaraEngine::~YaraEngine() {
    delete impl_;
    impl_ = NULL;
}

int YaraEngine::rule_count() const {
    return impl_ ? (int)impl_->rules.size() : 0;
}

void YaraEngine::clear() {
    if (impl_) impl_->rules.clear();
}

bool YaraEngine::load_string(const std::string& text,
                             const std::string& source_name) {
    if (!impl_) return false;

    std::string src = yara_strip_comments(text);
    size_t pos = 0;
    int added = 0;

    while (pos < src.size()) {
        std::string name, tags;
        size_t open = yara_find_rule(src, pos, name, tags);
        if (open == std::string::npos) break;

        std::string body;
        size_t after = 0;
        if (!yara_extract_body(src, open, body, after)) {
            SLOG_WARN("yara: unbalanced braces near rule '" + name +
                      "' in " + source_name);
            break;
        }
        pos = after;

        if ((int)impl_->rules.size() >= impl_->max_rules) {
            SLOG_WARN("yara: rule limit reached, ignoring '" + name + "'");
            continue;
        }

        YaraRule rule;
        rule.name = name;
        rule.tag = tags;
        if (!yara_parse_rule_body(body, rule, source_name + ":" + name))
            continue;   /* warning already logged */

        if (rule.description.empty()) rule.description = rule.name;
        impl_->rules.push_back(rule);
        added++;
    }

    if (added == 0)
        SLOG_WARN("yara: no valid rules loaded from " + source_name);
    return added > 0;
}

bool YaraEngine::load_file(const std::string& path) {
    std::ifstream in(path.c_str(), std::ios::in | std::ios::binary);
    if (!in) {
        SLOG_WARN("yara: cannot open rule file " + path);
        return false;
    }
    std::string data((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    in.close();
    return load_string(data, path);
}

bool YaraEngine::load_directory(const std::string& dir) {
    std::vector<std::string> files = Platform::list_dir(dir);
    bool any = false;
    for (size_t i = 0; i < files.size(); i++) {
        if (Platform::is_dir(files[i])) continue;
        std::string ext = Platform::extension(files[i]);
        if (ext == ".yar" || ext == ".yara") {
            if (load_file(files[i])) any = true;
        }
    }
    return any;
}

std::vector<YaraEngine::Match> YaraEngine::scan_buffer(
    const unsigned char* data, size_t len, const std::string& name) const {
    (void)name;
    std::vector<Match> out;
    if (!impl_ || !data) return out;

    for (size_t ri = 0; ri < impl_->rules.size(); ri++) {
        const YaraRule& rule = impl_->rules[ri];
        if (rule.cond_root < 0) continue;

        std::map<std::string, bool> matched;
        std::vector<std::string> ids;

        for (size_t pi = 0; pi < rule.patterns.size(); pi++) {
            const YaraPattern& p = rule.patterns[pi];
            bool m = false;
            if (p.kind == YK_HEX) {
                m = yara_hex_search(data, len, p.hex);
            } else {
                if (p.wide) {
                    std::string w = yara_widen(p.literal);
                    if (yara_find_literal(data, len, w, p.nocase, p.fullword))
                        m = true;
                }
                if (!m && (p.ascii || !p.wide)) {
                    if (yara_find_literal(data, len, p.literal, p.nocase, p.fullword))
                        m = true;
                }
            }
            matched[p.id] = m;
            if (m) ids.push_back(p.id);
        }

        if (yara_eval_cond(rule.cond, rule.cond_root, rule.patterns,
                           matched, (long long)len)) {
            Match mt;
            mt.rule = rule.name;
            mt.description = rule.description.empty() ? rule.name : rule.description;
            mt.author = rule.author;
            mt.tag = rule.tag;
            mt.severity = rule.severity;
            mt.matched_strings = ids;
            out.push_back(mt);
        }
    }
    return out;
}

std::vector<YaraEngine::Match> YaraEngine::scan_file(
    const std::string& path) const {
    std::vector<Match> out;
    std::ifstream in(path.c_str(), std::ios::in | std::ios::binary);
    if (!in) {
        SLOG_WARN("yara: cannot read scan target " + path);
        return out;
    }
    std::string data((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    in.close();
    if (data.empty()) return out;
    return scan_buffer((const unsigned char*)data.data(), data.size(), path);
}

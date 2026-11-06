#ifndef SENTINEL_H
#define SENTINEL_H

/*
 * SentinelXP - umbrella public header.
 *
 * Front-ends (the bundled CLI and any user-made GUI) include exactly one
 * header and get the whole engine:
 *
 *     #include "sentinel/sentinel.h"
 *
 *     int main() {
 *         SentinelEngine e;
 *         if (!e.init()) return 1;
 *         ScanResult r;
 *         if (e.check_file("C:\\sample.exe", r) && r.is_threat) { ... }
 *         e.shutdown();
 *     }
 *
 * Everything here is plain C++98 data: std::string, std::vector, ints and
 * small structs.  There is deliberately no GUI code anywhere in this tree -
 * a GUI is just one more consumer of this API, exactly like the CLI.
 */

#include "sentinel/version.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include "sentinel/logger.h"
#include "sentinel/compat.h"
#include "sentinel/hash_algos.h"
#include "sentinel/app_state.h"
#include "sentinel/settings.h"
#include "sentinel/hash_db.h"
#include "sentinel/scanner.h"
#include "sentinel/quarantine.h"
#include "sentinel/integrity.h"
#include "sentinel/realtime.h"
#include "sentinel/network.h"
#include "sentinel/fortifier.h"
#include "sentinel/tools.h"
#include "sentinel/telemetry.h"
#include "sentinel/hardening_survey.h"
#include "sentinel/yara.h"
#include "sentinel/sandbox.h"
#include "sentinel/pe_parser.h"
#include "sentinel/filename_analyzer.h"
#include "sentinel/pup_scanner.h"
#include "sentinel/cache_cleaner.h"
#include "sentinel/sysdir_monitor.h"
#include "sentinel/engine.h"

#endif /* SENTINEL_H */
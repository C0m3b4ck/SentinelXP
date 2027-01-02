#include "sentinel/engine.h"
#include "sentinel/version.h"
#include "sentinel/logger.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"

/* =====================================================================
 * SentinelEngine
 * ===================================================================== */

SentinelEngine::SentinelEngine()
    : scanner_(state_, db_),
      quarantine_(state_),
      integrity_(state_),
      realtime_(state_, db_),
      network_(state_),
      fortifier_(state_),
      metadata_wiper_(state_),
      temp_cleaner_(state_),
      exe_inspector_(state_),
      activity_wiper_(state_),
      rootkit_scanner_(state_),
      clipboard_(state_),
      packet_(state_),
      initialized_(false) {
}

SentinelEngine::~SentinelEngine() {
    shutdown();
}

bool SentinelEngine::init(const std::string& app_dir) {
    if (initialized_) return true;

    (void)app_dir;   /* paths default below the executable; app_dir reserved */

    /* Make sure the runtime directories exist before anything writes to them. */
    Platform::make_dir(Platform::config_dir());
    Platform::make_dir(Platform::data_dir());
    Platform::make_dir(Platform::logs_dir());
    Platform::make_dir(Platform::quarantine_dir());

    AppState& s = state_;
    s.settings_path  = Platform::join(Platform::config_dir(), "settings.ini");
    s.quarantine_dir = Platform::quarantine_dir();
    s.log_path       = Platform::join(Platform::logs_dir(), "sentinel.log");
    s.hash_db_path   = Platform::join(Platform::data_dir(), "hash_db.txt");

    Logger::instance().open(s.log_path);
    SLOG_INFO(std::string("SentinelXP ") + version() + " initialised on " +
              Platform::os_name());

    settings_.set_defaults(s);
    if (Platform::exists(s.settings_path)) {
        settings_.load(s.settings_path, s);
    } else {
        settings_.save(s.settings_path, s);
    }

    db_.load_builtin_hashes();
    if (Platform::exists(s.hash_db_path)) {
        db_.load(s.hash_db_path);
    }

    quarantine_.load_quarantine_index();

    /* Clipboard analysis and packet flagging consult the network lists.
       Auto-load the persisted list files when they exist. */
    clipboard_.set_network_monitor(&network_);
    packet_.set_network_monitor(&network_);
    if (Platform::exists(blacklist_path()))
        network_.load_blacklist(blacklist_path());
    if (Platform::exists(phishing_path()))
        network_.load_phishing_list(phishing_path());

    /* Telemetry stays local-only by design.  Given a path it persists there;
       with an empty path it stays in memory only. */
    telemetry_.set_path(Platform::join(Platform::config_dir(), "telemetry.tsv"));
    telemetry_.begin_session();

    /* Startup module auto-arm (Settings toggles).  Failures are non-fatal:
       a module that cannot start (missing rights, already running) simply
       stays off and the Shields lights reflect the real state.  The quick
       scan is deliberately NOT run here -- a synchronous scan would block
       startup; the GUI triggers it as a background job instead. */
    if (s.real_time_protection)
        realtime_.start_monitoring(Platform::temp_dir());
    if (s.network_monitor)
        network_.start();
    if (s.watchdog_on_startup) {
        SysDirMonitorConfig cfg;
        sysdir_monitor_.start(cfg);
    }

    /* Keep the logon Run-key entry in sync with the setting. */
    if (s.start_with_windows)
        compat_add_to_startup(s.minimize_to_tray);
    else
        compat_remove_from_startup();

    initialized_ = true;
    return true;
}

/* ---- startup registration ---- */

bool SentinelEngine::add_to_startup() {
    return compat_add_to_startup(state_.minimize_to_tray);
}

bool SentinelEngine::remove_from_startup() {
    return compat_remove_from_startup();
}

bool SentinelEngine::in_startup() const {
    return compat_is_in_startup();
}

void SentinelEngine::shutdown() {
    if (!initialized_) return;

    realtime_.stop_monitoring();
    network_.stop();
    packet_.stop_capture();
    clipboard_.stop();
    sysdir_monitor_.stop();
    scanner_.stop_scan();

    telemetry_.save(telemetry_.path());
    settings_.save(state_.settings_path, state_);

    Logger::instance().close();
    initialized_ = false;
}

bool SentinelEngine::initialized() const {
    return initialized_;
}

/* ---- front-end / identity ---- */

std::string SentinelEngine::version() {
    return SENTINEL_VERSION_STRING;
}

std::string SentinelEngine::codename() {
    return SENTINEL_CODENAME;
}

std::string SentinelEngine::platform_name() {
    return Platform::os_name();
}

std::string SentinelEngine::status_summary() const {
    std::string out;
    out += "SentinelXP " + version() + " (" + codename() + ")\n";
    out += "Platform       : " + Platform::os_name() + "\n";
    out += "Quarantine     : " + Str::itoa((long)quarantine_.count()) + " item(s)\n";
    out += "Realtime       : " + std::string(realtime_.is_running() ? "running" : "stopped") + "\n";
    out += "Network monitor: " + std::string(network_.is_running() ? "running" : "stopped") + "\n";
    out += "Clipboard      : " + std::string(clipboard_.is_running() ? "running" : "stopped") + "\n";
    out += "Packet capture : " + std::string(packet_.is_capturing() ? "running" : "stopped") + "\n";
    out += "System watchdog: " + std::string(sysdir_monitor_.is_running() ? "running" : "stopped") + "\n";
    out += "Scan results   : " + Str::itoa((long)state_.total_files_scanned) +
           " file(s), " + Str::itoa((long)state_.threats_found) + " threat(s)\n";
    out += "Telemetry      : " + std::string(telemetry_.enabled() ? "enabled" : "disabled") +
           " (" + Str::itoa((long)telemetry_.counters().total_events) + " event(s))\n";
    return out;
}

/* ---- persistent state ---- */

AppState& SentinelEngine::state() { return state_; }
const AppState& SentinelEngine::state() const { return state_; }

bool SentinelEngine::save_settings() {
    return settings_.save(state_.settings_path, state_);
}

bool SentinelEngine::load_settings() {
    return Platform::exists(state_.settings_path)
        ? settings_.load(state_.settings_path, state_)
        : false;
}

void SentinelEngine::reset_settings() {
    settings_.set_defaults(state_);
    settings_.save(state_.settings_path, state_);
}

/* ---- module accessors ---- */

Settings& SentinelEngine::settings() { return settings_; }
HashDatabase& SentinelEngine::hash_db() { return db_; }
Scanner& SentinelEngine::scanner() { return scanner_; }
QuarantineManager& SentinelEngine::quarantine() { return quarantine_; }
IntegrityChecker& SentinelEngine::integrity() { return integrity_; }
RealtimeMonitor& SentinelEngine::realtime() { return realtime_; }
NetworkMonitor& SentinelEngine::network() { return network_; }
ClipboardProtector& SentinelEngine::clipboard() { return clipboard_; }
PacketInspector& SentinelEngine::packet_inspector() { return packet_; }
Fortifier& SentinelEngine::fortifier() { return fortifier_; }
Telemetry& SentinelEngine::telemetry() { return telemetry_; }
HardeningSurvey& SentinelEngine::survey() { return survey_; }
PupScanner& SentinelEngine::pup_scanner() { return pup_scanner_; }
CacheCleaner& SentinelEngine::cache_cleaner() { return cache_cleaner_; }
SysDirMonitor& SentinelEngine::sysdir_monitor() { return sysdir_monitor_; }
MetadataWiper& SentinelEngine::metadata_wiper() { return metadata_wiper_; }
TempCleaner& SentinelEngine::temp_cleaner() { return temp_cleaner_; }
ExeInspector& SentinelEngine::exe_inspector() { return exe_inspector_; }
ActivityWiper& SentinelEngine::activity_wiper() { return activity_wiper_; }
RootkitScanner& SentinelEngine::rootkit_scanner() { return rootkit_scanner_; }
Sandbox& SentinelEngine::sandbox() { return sandbox_; }
YaraEngine& SentinelEngine::yara() { return yara_; }

/* ---- scanning conveniences ---- */

void SentinelEngine::scan_file(const std::string& path) {
    scanner_.scan_file(path);
}

void SentinelEngine::scan_directory(const std::string& path, bool recursive) {
    scanner_.scan_directory(path, recursive);
}

void SentinelEngine::scan_custom(const std::string& path, bool recursive) {
    scanner_.scan_custom(path, recursive);
}

void SentinelEngine::scan_quick() { scanner_.scan_quick(); }
void SentinelEngine::scan_full()  { scanner_.scan_full(); }
void SentinelEngine::stop_scan()  { scanner_.stop_scan(); }

bool SentinelEngine::scan_in_progress() const { return state_.scan_in_progress; }
int  SentinelEngine::scan_progress() const    { return state_.scan_progress; }
std::string SentinelEngine::scan_current_file() const { return state_.scan_current_file; }
int  SentinelEngine::threats_found() const    { return state_.threats_found; }
int  SentinelEngine::files_scanned() const    { return state_.total_files_scanned; }

const std::vector<ScanResult>& SentinelEngine::scan_results() const {
    return state_.scan_results;
}

bool SentinelEngine::check_file(const std::string& path, ScanResult& out) {
    return scanner_.check_file(path, out);
}

/* ---- quarantine conveniences ---- */

const std::vector<QuarantineEntry>& SentinelEngine::quarantine_list() const {
    return state_.quarantine_entries;
}

bool SentinelEngine::quarantine_file(const std::string& path,
                                     const std::string& threat_name) {
    bool ok = quarantine_.quarantine_file(path, threat_name);
    if (ok && telemetry_.enabled()) {
        telemetry_.record_quarantine(threat_name, path, state_.quarantine_dir);
    }
    return ok;
}

bool SentinelEngine::quarantine_restore(int index) {
    return quarantine_.restore_file(index);
}

bool SentinelEngine::quarantine_delete(int index) {
    return quarantine_.delete_file(index);
}

bool SentinelEngine::quarantine_delete_all() {
    return quarantine_.delete_all();
}

/* ---- shields conveniences ---- */

bool SentinelEngine::realtime_start(const std::string& watch_dir) {
    bool started = realtime_.start_monitoring(watch_dir);
    if (started) state_.real_time_protection = true;
    return started;
}

bool SentinelEngine::realtime_stop() {
    bool stopped = realtime_.stop_monitoring();
    if (stopped) state_.real_time_protection = realtime_.is_running();
    return stopped;
}

bool SentinelEngine::realtime_running() const {
    return realtime_.is_running();
}

bool SentinelEngine::network_start() {
    bool started = network_.start();
    if (started) state_.network_monitor = true;
    return started;
}

bool SentinelEngine::network_stop() {
    bool stopped = network_.stop();
    if (stopped) state_.network_monitor = network_.is_running();
    return stopped;
}

bool SentinelEngine::network_running() const {
    return network_.is_running();
}

/* ---- clipboard conveniences ---- */

bool SentinelEngine::clipboard_start() { return clipboard_.start(); }
bool SentinelEngine::clipboard_stop()  { return clipboard_.stop(); }

bool SentinelEngine::clipboard_running() const {
    return clipboard_.is_running();
}

/* ---- packet capture conveniences ---- */

bool SentinelEngine::packet_start(const std::string& interface_name) {
    return packet_.start_capture(interface_name);
}

bool SentinelEngine::packet_stop() {
    return packet_.stop_capture();
}

bool SentinelEngine::packet_capturing() const {
    return packet_.is_capturing();
}

/* ---- network list management conveniences ---- */

std::string SentinelEngine::blacklist_path() const {
    return Platform::join(Platform::data_dir(), "blacklist.txt");
}

std::string SentinelEngine::phishing_path() const {
    return Platform::join(Platform::data_dir(), "phishing.txt");
}

bool SentinelEngine::blacklist_add(const std::string& ip,
                                   const std::string& country,
                                   const std::string& reason) {
    if (!network_.add_blacklist_entry(ip, country, reason)) return false;
    return blacklist_save();
}

bool SentinelEngine::blacklist_remove(const std::string& ip) {
    if (!network_.remove_blacklist_entry(ip)) return false;
    return blacklist_save();
}

bool SentinelEngine::blacklist_save() {
    return network_.save_blacklist(blacklist_path());
}

bool SentinelEngine::blacklist_reload() {
    return network_.load_blacklist(blacklist_path());
}

bool SentinelEngine::phishing_add(const std::string& domain,
                                  const std::string& target_site,
                                  int severity) {
    if (!network_.add_phishing_entry(domain, target_site, severity)) return false;
    return phishing_save();
}

bool SentinelEngine::phishing_remove(const std::string& domain) {
    if (!network_.remove_phishing_entry(domain)) return false;
    return phishing_save();
}

bool SentinelEngine::phishing_save() {
    return network_.save_phishing_list(phishing_path());
}

bool SentinelEngine::phishing_reload() {
    return network_.load_phishing_list(phishing_path());
}

/* ---- fortifier conveniences ---- */

std::vector<PortRule> SentinelEngine::port_rules() const {
    return fortifier_.get_rules();
}

bool SentinelEngine::port_block(unsigned short port) {
    return fortifier_.block_port(port);
}

bool SentinelEngine::port_unblock(unsigned short port) {
    return fortifier_.unblock_port(port);
}

bool SentinelEngine::port_is_blocked(unsigned short port) const {
    return fortifier_.is_port_blocked(port);
}

bool SentinelEngine::fortify_apply_all() {
    return fortifier_.apply_all_rules();
}

bool SentinelEngine::fortify_restore_all() {
    return fortifier_.restore_all_rules();
}

/* ---- hardening conveniences ---- */

HardeningReport SentinelEngine::hardening_report() const {
    return survey_.build_report();
}

ApplyResult SentinelEngine::hardening_apply(const HardeningReport& r, bool dry_run) {
    return survey_.apply(r, dry_run, &fortifier_);
}

std::vector<LocalServiceState> SentinelEngine::hardening_service_states() const {
    return survey_.survey_mapped_services();
}

/* ---- telemetry conveniences ---- */

void SentinelEngine::telemetry_begin_session() {
    telemetry_.begin_session();
}

TelemetrySnapshot SentinelEngine::telemetry_snapshot() const {
    return telemetry_.snapshot();
}
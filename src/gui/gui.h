#ifndef GUI_H
#define GUI_H

#include "app_state.h"
#include "settings.h"
#include "hash_db.h"
#include "scanner.h"
#include "realtime.h"
#include "network.h"
#include "fortifier.h"
#include "integrity.h"
#include "quarantine.h"
#include "tools.h"

#include <FL/Fl.H>
#include <FL/Fl_Window.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Group.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Progress.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Output.H>
#include <FL/Fl_Menu_Bar.H>
#include <FL/Fl_File_Chooser.H>
#include <FL/fl_ask.H>

/* ---- Layout constants ---- */
#define SIDEBAR_W      140
#define TITLE_BAR_H    32
#define BTN_BACK_H     30
#define BTN_BACK_PAD   8

/* ---- Message panel color constants ---- */
#define CLR_MSG_INFO    0x0055E500
#define CLR_MSG_SUCCESS 0x00800000
#define CLR_MSG_WARN    0xC0A00000
#define CLR_MSG_ERROR   0xCC000000

/* ---- XP Luna palette ---- */
#define CLR_XP_BLUE        0x0055E500
#define CLR_XP_LIGHT       0x3D95FF00
#define CLR_XP_DARK        0x003DA600
#define CLR_XP_SEP         0xC0C0C000
#define CLR_XP_FACE        0xECE9D800
#define CLR_XP_HIGHLIGHT   0x316AC500
#define CLR_GREEN          0x00800000
#define CLR_YELLOW         0xC0A00000
#define CLR_RED            0xCC000000
#define CLR_PANEL_BG       0xECE9D800
#define CLR_WHITE          0xFFFFFF00
#define CLR_SIDEBAR_BG     0x003DA600
#define CLR_SIDEBAR_BTN    0x0048B200
#define CLR_SIDEBAR_ACT    0x316AC500
#define CLR_SIDEBAR_FG     0xFFFFFF00
#define CLR_SIDEBAR_NFG    0xD0D0D000

class SentinelUI {
public:
    SentinelUI();
    ~SentinelUI();

    void show();
    void hide();
    void switch_panel(int panel);

    void update_home_status();
    void update_scan_progress();
    void update_shield_status();
    void log_scan_message(const std::string& msg);
    void log_to_display(Fl_Text_Display* display, const std::string& msg);

    /* Show a full-screen message panel */
    void show_message(const char* title, const char* body,
                      unsigned long type_color, int back_panel);

    AppState app_state;
    Settings settings;
    HashDatabase hash_db;
    Scanner* scanner;
    RealtimeMonitor* realtime_monitor;
    ClipboardProtector* clipboard_protector;
    NetworkMonitor* network_monitor;
    PacketInspector* packet_inspector;
    Fortifier* fortifier;
    IntegrityChecker* integrity_checker;
    QuarantineManager* quarantine_manager;
    MetadataWiper* metadata_wiper;
    TempCleaner* temp_cleaner;
    ExeInspector* exe_inspector;
    ActivityWiper* activity_wiper;
    RootkitScanner* rootkit_scanner;
    PUPScanner* pup_scanner;

    Fl_Window* main_window;

    /* Sidebar navigation buttons */
    Fl_Button* nav_buttons[7];

    /* Panels */
    Fl_Group* home_panel;
    Fl_Group* scan_panel;
    Fl_Group* shields_panel;
    Fl_Group* tools_panel;
    Fl_Group* settings_panel;
    Fl_Group* about_panel;
    Fl_Group* password_panel;
    Fl_Group* message_panel;

    /* Message panel widgets */
    Fl_Box* msg_title_box;
    Fl_Text_Display* msg_display;
    Fl_Text_Buffer* msg_buffer;
    Fl_Button* msg_back_btn;

    /* Home */
    Fl_Box* home_status_box;
    Fl_Box* home_subtitle;
    Fl_Box* home_scan_stat;
    Fl_Box* home_threat_stat;
    Fl_Box* home_quarantine_stat;
    Fl_Box* home_rt_stat;
    Fl_Box* home_tip_text;

    /* Scan */
    Fl_Progress* scan_progress;
    Fl_Box* scan_file_label;
    Fl_Text_Display* scan_log_display;
    Fl_Text_Buffer* scan_log_buffer;

    /* Shields */
    Fl_Check_Button* sh_rt;
    Fl_Check_Button* sh_filemon;
    Fl_Check_Button* sh_behaviour;
    Fl_Check_Button* sh_clipboard;
    Fl_Check_Button* sh_netmon;
    Fl_Check_Button* sh_phishing;
    Fl_Check_Button* sh_mitm;
    Fl_Check_Button* sh_packet;
    Fl_Check_Button* sh_download;
    Fl_Check_Button* sh_ports;

    /* Password tester */
    Fl_Input* pw_input;
    Fl_Box* pw_strength_bar;
    Fl_Box* pw_strength_label;
    Fl_Box* pw_detail_upper;
    Fl_Box* pw_detail_lower;
    Fl_Box* pw_detail_digits;
    Fl_Box* pw_detail_special;
    Fl_Box* pw_detail_length;
    Fl_Box* pw_crack_time;

    /* Quarantine dialog */
    Fl_Window* quarantine_dialog;
    Fl_Text_Display* quar_list_display;
    Fl_Text_Buffer* quar_list_buffer;

    void refresh_quarantine_list();
    void evaluate_password();

private:
    void build_ui();
    void create_sidebar();
    void create_home_panel(int x, int y, int w, int h);
    void create_scan_panel(int x, int y, int w, int h);
    void create_shields_panel(int x, int y, int w, int h);
    void create_tools_panel(int x, int y, int w, int h);
    void create_settings_panel(int x, int y, int w, int h);
    void create_about_panel(int x, int y, int w, int h);
    void create_password_panel(int x, int y, int w, int h);
    void create_message_panel(int x, int y, int w, int h);
    void create_quarantine_dialog();
    void update_sidebar_highlight(int panel);
};

#endif

/*
 * SentinelXP GUI - hidden --export-fl support: serialise the live widget
 * tree to a FLUID (.fl) design file.
 *
 * The GUI is built programmatically (C++); this exporter walks the real
 * widget tree and writes the equivalent .fl file so the layout can be
 * inspected and edited with fluid, then fed back through `fluid -c`.
 *
 * Format notes (verified against fluid 1.3.x):
 *   - the window is written as class Fl_Window with a "type Double"
 *     attribute (fluid has no Fl_Double_Window class; codegen then emits
 *     new Fl_Double_Window(...));
 *   - labels are brace-quoted; \ { } are backslash-escaped; raw newlines
 *     and double quotes pass through literally;
 *   - attributes (box/align/labelsize/labelfont/color/minimum/maximum)
 *     are unquoted tokens on the xywh line;
 *   - menu bars carry their items as Submenu/MenuItem children using the
 *     same flat-array convention as FLTK itself (FL_SUBMENU parents, null
 *     terminators).
 */

#include "gui.h"

#include <cstdio>

#include <FL/Fl.H>
#include <FL/Fl_Window.H>
#include <FL/Fl_Double_Window.H>
#include <FL/Fl_Group.H>
#include <FL/Fl_Tabs.H>
#include <FL/Fl_Scroll.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Light_Button.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Round_Button.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Value_Input.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Browser_.H>
#include <FL/Fl_Progress.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_Menu_Bar.H>
#include <FL/Fl_Menu_.H>
#include <FL/Fl_Scrollbar.H>

namespace {

/* Most-derived first: the dynamic_cast chain must not match a base
   before its derived classes had a chance. */
const char* fl_class_of(Fl_Widget* w) {
    if (dynamic_cast<Fl_Window*>(w))       return "Fl_Window";
    if (dynamic_cast<Fl_Menu_Bar*>(w))     return "Fl_Menu_Bar";
    if (dynamic_cast<Fl_Value_Input*>(w))  return "Fl_Value_Input";
    if (dynamic_cast<Fl_Input*>(w))        return "Fl_Input";
    if (dynamic_cast<Fl_Check_Button*>(w)) return "Fl_Check_Button";
    if (dynamic_cast<Fl_Round_Button*>(w)) return "Fl_Round_Button";
    if (dynamic_cast<Fl_Light_Button*>(w)) return "Fl_Light_Button";
    if (dynamic_cast<Fl_Button*>(w))       return "Fl_Button";
    if (dynamic_cast<Fl_Tabs*>(w))         return "Fl_Tabs";
    if (dynamic_cast<Fl_Scroll*>(w))       return "Fl_Scroll";
    if (dynamic_cast<Fl_Text_Display*>(w)) return "Fl_Text_Display";
    if (dynamic_cast<Fl_Browser*>(w))      return "Fl_Browser";
    if (dynamic_cast<Fl_Browser_*>(w))     return "Fl_Browser_";
    if (dynamic_cast<Fl_Progress*>(w))     return "Fl_Progress";
    if (dynamic_cast<Fl_Group*>(w))        return "Fl_Group";
    if (dynamic_cast<Fl_Box*>(w))          return "Fl_Box";
    return "Fl_Widget";
}

/* Writes "label {...}" including the closing brace; the caller appends
   " open" (windows/menus) or "\n". */
void put_label(FILE* f, int ind, const char* lbl) {
    fprintf(f, "%*slabel {", ind * 2, "");
    for (const char* p = lbl; *p; p++) {
        if (*p == '\\' || *p == '{' || *p == '}') fputc('\\', f);
        fputc(*p, f);
    }
    fputc('}', f);
}

/* Constructor defaults, verified against the vendored FLTK 1.1.10
   sources.  An attribute equal to its class default is left out: fluid
   renders the same thing and the file stays readable. */
int fl_default_box(Fl_Widget* w) {
    if (dynamic_cast<Fl_Check_Button*>(w) ||
        dynamic_cast<Fl_Round_Button*>(w)) return FL_NO_BOX;
    if (dynamic_cast<Fl_Button*>(w))       return FL_UP_BOX;
    if (dynamic_cast<Fl_Input*>(w))        return FL_DOWN_BOX;
    if (dynamic_cast<Fl_Progress*>(w))     return FL_DOWN_BOX;
    if (dynamic_cast<Fl_Text_Display*>(w)) return FL_DOWN_FRAME;
    if (dynamic_cast<Fl_Tabs*>(w))         return FL_THIN_UP_BOX;
    return FL_NO_BOX;
}

int fl_default_align(Fl_Widget* w) {
    if (dynamic_cast<Fl_Menu_Bar*>(w))     return FL_ALIGN_CENTER;
    if (dynamic_cast<Fl_Light_Button*>(w)) return FL_ALIGN_LEFT | FL_ALIGN_INSIDE;
    if (dynamic_cast<Fl_Button*>(w))       return FL_ALIGN_CENTER;
    if (dynamic_cast<Fl_Box*>(w))          return FL_ALIGN_CENTER;
    if (dynamic_cast<Fl_Browser_*>(w))     return FL_ALIGN_BOTTOM;
    if (dynamic_cast<Fl_Input*>(w))        return FL_ALIGN_LEFT;
    if (dynamic_cast<Fl_Progress*>(w))     return FL_ALIGN_INSIDE;
    return FL_ALIGN_TOP;   /* Fl_Group family: Group/Tabs/Scroll/Text_Display */
}

const char* fl_box_name(int b) {
    switch (b) {
        case FL_NO_BOX:            return "FL_NO_BOX";
        case FL_FLAT_BOX:          return "FL_FLAT_BOX";
        case FL_UP_BOX:            return "FL_UP_BOX";
        case FL_DOWN_BOX:          return "FL_DOWN_BOX";
        case FL_UP_FRAME:          return "FL_UP_FRAME";
        case FL_DOWN_FRAME:        return "FL_DOWN_FRAME";
        case FL_THIN_UP_BOX:       return "FL_THIN_UP_BOX";
        case FL_THIN_DOWN_BOX:     return "FL_THIN_DOWN_BOX";
        case FL_THIN_UP_FRAME:     return "FL_THIN_UP_FRAME";
        case FL_THIN_DOWN_FRAME:   return "FL_THIN_DOWN_FRAME";
        case FL_ENGRAVED_BOX:      return "FL_ENGRAVED_BOX";
        case FL_EMBOSSED_BOX:      return "FL_EMBOSSED_BOX";
        case FL_ENGRAVED_FRAME:    return "FL_ENGRAVED_FRAME";
        case FL_EMBOSSED_FRAME:    return "FL_EMBOSSED_FRAME";
        case FL_BORDER_BOX:        return "FL_BORDER_BOX";
        default:                   return 0;   /* dynamic box types */
    }
}

const char* fl_color_name(unsigned c) {
    switch (c) {
        case FL_BLACK:        return "FL_BLACK";
        case FL_RED:          return "FL_RED";
        case FL_GREEN:        return "FL_GREEN";
        case FL_YELLOW:       return "FL_YELLOW";
        case FL_BLUE:         return "FL_BLUE";
        case FL_MAGENTA:      return "FL_MAGENTA";
        case FL_CYAN:         return "FL_CYAN";
        case FL_DARK_RED:     return "FL_DARK_RED";
        case FL_DARK_GREEN:   return "FL_DARK_GREEN";
        case FL_DARK_YELLOW:  return "FL_DARK_YELLOW";
        case FL_DARK_BLUE:    return "FL_DARK_BLUE";
        case FL_DARK_MAGENTA: return "FL_DARK_MAGENTA";
        case FL_DARK_CYAN:    return "FL_DARK_CYAN";
        case FL_WHITE:        return "FL_WHITE";
        default:              return 0;   /* theme/dynamic colors */
    }
}

const char* fl_font_name(int f) {
    switch (f) {
        case FL_HELVETICA:               return "FL_HELVETICA";
        case FL_HELVETICA_BOLD:          return "FL_HELVETICA_BOLD";
        case FL_HELVETICA_ITALIC:        return "FL_HELVETICA_ITALIC";
        case FL_HELVETICA_BOLD_ITALIC:   return "FL_HELVETICA_BOLD_ITALIC";
        case FL_COURIER:                 return "FL_COURIER";
        case FL_COURIER_BOLD:            return "FL_COURIER_BOLD";
        case FL_COURIER_ITALIC:          return "FL_COURIER_ITALIC";
        case FL_COURIER_BOLD_ITALIC:     return "FL_COURIER_BOLD_ITALIC";
        case FL_TIMES:                   return "FL_TIMES";
        case FL_TIMES_BOLD:              return "FL_TIMES_BOLD";
        case FL_TIMES_ITALIC:            return "FL_TIMES_ITALIC";
        case FL_TIMES_BOLD_ITALIC:       return "FL_TIMES_BOLD_ITALIC";
        case FL_SYMBOL:                  return "FL_SYMBOL";
        case FL_SCREEN:                  return "FL_SCREEN";
        case FL_SCREEN_BOLD:             return "FL_SCREEN_BOLD";
        case FL_ZAPF_DINGBATS:           return "FL_ZAPF_DINGBATS";
        default:                         return 0;
    }
}

/* FLTK flat menu array: an FL_SUBMENU item owns the items that follow;
   a null item closes the innermost open submenu.  Returns the null that
   closes the submenu rooted at m (m must carry FL_SUBMENU). */
const Fl_Menu_Item* skip_submenu(const Fl_Menu_Item* m) {
    const Fl_Menu_Item* c = m + 1;
    for (; c->text; c++) {
        if (c->flags & FL_SUBMENU) c = skip_submenu(c);
    }
    return c;
}

void emit_menu_items(FILE* f, int ind, const Fl_Menu_Item* m) {
    for (; m->text; ) {
        if (m->flags & FL_SUBMENU) {
            fprintf(f, "%*sSubmenu {} {\n", ind * 2, "");
            put_label(f, ind + 1, m->text);
            fprintf(f, " open\n");
            fprintf(f, "%*s  xywh {0 0 100 20}\n", ind * 2, "");
            fprintf(f, "%*s} {\n", ind * 2, "");
            emit_menu_items(f, ind + 1, m + 1);
            fprintf(f, "%*s}\n", ind * 2, "");
            m = skip_submenu(m) + 1;
        } else {
            fprintf(f, "%*sMenuItem {} {\n", ind * 2, "");
            put_label(f, ind + 1, m->text);
            fprintf(f, " open\n");
            fprintf(f, "%*s  xywh {0 0 100 20}\n", ind * 2, "");
            fprintf(f, "%*s}\n", ind * 2, "");
            m++;
        }
    }
}

void emit_widget(FILE* f, int ind, Fl_Widget* w) {
    const bool window  = (dynamic_cast<Fl_Window*>(w) != 0);
    const bool dblwin  = (dynamic_cast<Fl_Double_Window*>(w) != 0);
    const bool menubar = (dynamic_cast<Fl_Menu_Bar*>(w) != 0);
    const bool textdis = (dynamic_cast<Fl_Text_Display*>(w) != 0);
    /* Browsers are Fl_Groups, but their internal scrollbar widgets are
       not design content: treat browsers as leaves. */
    const bool browser = (dynamic_cast<Fl_Browser_*>(w) != 0);
    const bool groupy  = (dynamic_cast<Fl_Group*>(w) != 0) && !textdis && !browser;

    fprintf(f, "%*s%s {} {\n", ind * 2, "", fl_class_of(w));

    const char* lbl = w->label();
    if (window) {
        if (lbl && *lbl) { put_label(f, ind + 1, lbl); fputs(" open\n", f); }
        else             { fprintf(f, "%*s  open\n", ind * 2, ""); }
    } else if (lbl && *lbl) {
        put_label(f, ind + 1, lbl);
        fputs("\n", f);
    }

    /* geometry + attributes */
    fprintf(f, "%*s  xywh {%d %d %d %d}", ind * 2, "",
            w->x(), w->y(), w->w(), w->h());
    if (window && dblwin) fputs(" type Double", f);
    if (window)           fputs(" visible", f);

    /* Window chrome (box/align/font/size/colour) is not editable in
       fluid and only adds noise; everything else is emitted only when
       it differs from the class default. */
    if (!window) {
        const int bx = w->box();
        if (bx != FL_NO_BOX && bx != fl_default_box(w)) {
            const char* bn = fl_box_name(bx);
            if (bn) fprintf(f, " box %s", bn);
        }
        if (w->align() != fl_default_align(w))
            fprintf(f, " align %d", w->align());
        if (w->labelsize() != 0 && w->labelsize() != FL_NORMAL_SIZE)
            fprintf(f, " labelsize %d", w->labelsize());
        if (w->labelfont() != 0) {
            const char* fn = fl_font_name(w->labelfont());
            if (fn) fprintf(f, " labelfont %s", fn);
        }
        const char* cn = fl_color_name(w->color());
        if (cn) fprintf(f, " color %s", cn);
    }
    if (Fl_Value_Input* vi = dynamic_cast<Fl_Value_Input*>(w))
        fprintf(f, " minimum %d maximum %d",
                (int)vi->minimum(), (int)vi->maximum());
    fputc('\n', f);

    if (menubar) {
        fprintf(f, "%*s} {\n", ind * 2, "");
        Fl_Menu_Bar* mb = static_cast<Fl_Menu_Bar*>(w);
        if (mb->menu()) emit_menu_items(f, ind + 1, mb->menu());
        fprintf(f, "%*s}\n", ind * 2, "");
        return;
    }
    if (groupy) {
        fprintf(f, "%*s} {\n", ind * 2, "");
        Fl_Group* g = static_cast<Fl_Group*>(w);
        for (int i = 0; i < g->children(); i++) {
            Fl_Widget* c = g->child(i);
            if (dynamic_cast<Fl_Scrollbar*>(c)) continue;  /* internal */
            emit_widget(f, ind + 1, c);
        }
        fprintf(f, "%*s}\n", ind * 2, "");
        return;
    }
    fprintf(f, "%*s}\n", ind * 2, "");
}

} /* namespace */

void gui_export_fl(const char* path) {
    FILE* f = fopen(path, "w");
    if (!f) return;
    fputs("# data file for the Fltk User Interface Designer (fluid)\n"
          /* Version tag of the vendored FLTK 1.1.10 (what fluid 1.1.10
             itself writes: FL_VERSION 1.011 formatted as %.4f). */
          "version 1.0110\n"
          "header_name {.h}\n"
          "code_name {.cxx}\n"
          "Function {} {open\n"
          "} {\n", f);
    if (Fl_Window* win = gui_window()) emit_widget(f, 1, win);
    fputs("}\n", f);
    fclose(f);
}
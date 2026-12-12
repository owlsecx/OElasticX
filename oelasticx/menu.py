from __future__ import annotations

import sys
import time

from . import ansi_colour_system as ui
from . import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import module_about, module_audit_file, module_audit_root, module_category_view, module_demo, module_hardening_template, module_parsed_view, module_rules, module_scan_local, module_settings
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Config File",   "elasticsearch.yml / opensearch.yml"),
    ("2",  C.GREEN,   "Audit Offline Root",  "discover & audit a mounted tree"),
    ("3",  C.GREEN,   "Scan This Host",      "find configs on this host"),
    ("4",  C.CYAN,    "Category View",       "re-show last findings by category"),
    ("5",  C.CYAN,    "Parsed Settings",     "dotted view of how the file was read"),
    ("6",  C.CYAN,    "Audit Aux File",      "jvm.options / users / internal_users.yml"),
    ("7",  C.MAGENTA, "Hardened Template",   "secure baseline elasticsearch.yml"),
    ("8",  C.MAGENTA, "Rule Catalogue",      "IDs, severity, CIS-ES, CWE, ATT&CK"),
    ("9",  C.BLUE,    "Self-Test Demo",      "weak vs hardened config"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, filters, expectations ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]


_DISPATCH = {
    "1": module_audit_file,
    "2": module_audit_root,
    "3": module_scan_local,
    "4": module_category_view,
    "5": module_parsed_view,
    "6": module_audit_file,
    "7": module_hardening_template,
    "8": module_rules,
    "9": module_demo,
    "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

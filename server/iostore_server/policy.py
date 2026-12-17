"""What every agent enforces. Sent with each heartbeat answer, so it can change without a new agent.

reset_tools      "Reset this PC" and Sysprep. Stopped when a person (not Windows itself) starts them.
bitlocker_off    command lines that turn BitLocker off or pause it. Stopped when a person starts them
                 during admin time and the 10 minutes after it (Windows updates that pause BitLocker
                 run as SYSTEM and are not touched).
Each stop is a red alert in the activity log and in Teams.
admin_minutes    the lengths of admin time a person may ask for (an IT owner chooses them in Settings,
                 Admin time; see admintime.py)
admin_max_minutes  the longest admin time IT may give or set. The agent refuses an admin time job, or a
                 change of the time left, that is longer.
other_apps       whether people may uninstall apps that are not from the IO Store, and which apps are
                 protected (otherapps.py)
admin_warn_minutes   how many minutes before the end the IO Store app warns the person
admin_close_at_end   when admin time ends, the agent closes the programs the person opened with admin
                 rights during it (they would keep admin rights otherwise)
requests         for the IO Store app: may people send requests to IT now (pause, office hours), the
                 ticket number and the rules people accept (requestrules.py). The server checks again.
admin_health     what happens to admin time on a laptop with a security problem (flag, block or off), so the
                 IO Store app's My laptop page can say it. The server decides.
updates          how often the agent checks for newer versions of its IO Store apps, and IT's "Check all laptops
                 now" (laptops that checked before that time check again at once; updates.py)

Remote-support and screen-sharing apps (AnyDesk, UltraViewer, TeamViewer, Quick Assist and others) are
never stopped: IT uses them to help people who work remotely.
"""

POLICY_VERSION = 7

RESET_TOOLS = ["systemreset.exe", "sysprep.exe"]

BITLOCKER_OFF = [
    r"manage-bde(\.exe)?[\"']?\s.*-(off|pause|disable|protectors\s+-disable|protectors\s+-delete)\b",
    r"\b(disable|suspend)-bitlocker\b",
    r"\bclear-bitlockerautounlock\b",
    r"\b(disablekeyprotectors|decrypt)\b.*\bwin32_encryptablevolume\b",
    r"\bwin32_encryptablevolume\b.*\b(disablekeyprotectors|decrypt)\b",
]

WATCH_AFTER_MINUTES = 10

ADMIN_MINUTES = [15, 30]           # the standard, until an IT owner changes it (admintime.DEFAULT)

# Shown in the IO Store app when the laptop cannot reach the server because it is not on the office network
# (the server is on the company's private network). IT can change it in the panel (Settings, Organization).
OFFLINE_MESSAGE_MAX = 300


def default_offline_message(org: str) -> str:
    return (f"You are not connected to the {org or 'company'} office network. If you are working from home or "
            "outside the office, connect to the company VPN, then press Try again.")


def notice_for_agent(cfg) -> dict:
    """What the IO Store app shows when the server cannot be reached. The agent keeps the last copy, because
    the app needs it exactly when the server is away."""
    org = cfg["org_name"]
    return {"offline_message": (cfg["offline_message"] or "").strip() or default_offline_message(org),
            "org_name": org, "support_email": cfg["support_email"], "support_phone": cfg["support_phone"],
            "support_url": cfg["support_url"]}


def for_agent(rules: dict | None = None, other: dict | None = None, req: dict | None = None,
              upd: dict | None = None, others_upd: dict | None = None) -> dict:
    """rules: the organization's admin time rules (admintime.get); other: who may uninstall apps that are not
    from the IO Store, and which are protected (otherapps.get); req: the request rules (requestrules.get); upd: the
    update settings (updates.get); others_upd: how apps that are not in the IO Store are updated (otherupdates.get)."""
    from . import admintime, otherapps, otherupdates, requestrules, updates
    rules = rules or dict(admintime.DEFAULT)
    other = other or dict(otherapps.DEFAULT)
    req = req or requestrules._clean(None)
    return {"version": POLICY_VERSION, "reset_tools": RESET_TOOLS, "bitlocker_off": BITLOCKER_OFF,
            "watch_after_minutes": WATCH_AFTER_MINUTES, "admin_minutes": list(rules["ask"]),
            "admin_max_minutes": int(rules["max"]), "admin_warn_minutes": int(rules.get("warn", 5)),
            "admin_close_at_end": bool(rules.get("close_at_end", True)),
            "other_apps": {"allowed": bool(other["allowed"]), "protected": list(other["protected"])},
            "requests": requestrules.for_app(req),
            "admin_health": rules.get("health", "flag") if rules.get("health") in ("flag", "block", "off") else "flag",
            "updates": dict(updates.for_agent(upd), others=otherupdates.for_agent(others_upd))}

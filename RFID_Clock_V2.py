# =============================================================================
# RFID TIME TRACKING SYSTEM
# =============================================================================
# HOW TO RUN:
#   1. Open Git Bash:
#        cd /c/Users/CYBERBLUE4/kimai-docker
#        source venv/Scripts/activate
#        python RFID_Clock_V2.py
#   Admin access: scan the MASTER card or an assigned mentor card at the terminal.
#   3. Open browser: http://localhost:5000
#      Admin panel: http://localhost:5000/admin
#
# HOW TO STOP:
#   Press Ctrl+C in Git Bash
# =============================================================================

# Standard-library modules provide dates, file access, JSON/CSV handling, logging,
# regular expressions, queues, threading, and other system utilities.
import datetime
import gspread
import csv
import logging
import time
import json
import os
import re
import queue
import glob
# Third-party integrations: Google Sheets authentication and the Flask web server.
from google.oauth2.service_account import Credentials
from flask import Flask, render_template_string, request, jsonify, redirect, url_for, session
from functools import wraps
import secrets
import threading

# Fernet encrypts the separate role backup and detects invalid or mismatched keys.
from cryptography.fernet import Fernet, InvalidToken

# =============================================================================
# CONFIG
# =============================================================================

app = Flask(__name__)

# Local paths are relative to the process working directory. Keep the program
# running from the expected project folder so these files resolve consistently.
LOG_FILE = "../../Documents/Code/terminal_log.json"

# Default clock-out time used at midnight if nobody else clocked out today
MIDNIGHT_FALLBACK_HOUR = 22  # 10:00 PM
MIDNIGHT_FALLBACK_MINUTE = 0

# How many seconds master mode stays active before auto-exiting
MASTER_MODE_TIMEOUT = 5

# Delay in seconds between each Google Sheets write
SHEETS_WRITE_DELAY = 4

# How many times to retry a write if it hits a 429, and how long to wait
SHEETS_RETRY_LIMIT = 5
SHEETS_RETRY_WAIT = 15  # seconds to wait before retrying after a 429

# Season dates control which clock-out sessions are included in the annual summary.
# =============================================================================
# SEASON CONFIG
# =============================================================================

SEASON_START_MONTH = 1
SEASON_START_DAY = 10


# Return True once the current date has reached this year's configured season start.
def in_season():
    today = datetime.date.today()
    return today >= datetime.date(today.year, SEASON_START_MONTH, SEASON_START_DAY)


# Use the current calendar year to name the Google Sheets season tab.
def season_year():
    return str(datetime.date.today().year)


# =============================================================================
# RFID USERS
# =============================================================================

# Known team-member RFID IDs. Card numbers are strings so leading zeroes are preserved.
USER_TAGS = {
    "0012215466": "Chris",
    "0012227714": "Gupta",
    "0011820790": "Siddhant",
    "0012206891": "Paul",
    "0006920701": "Nathan",
    "0012997064": "Logan",
    "0007904822": "Kevin",
    "0012240465": "Carter",
    "0012645829": "Oliver",
    "0012258639": "Kamden",
    "0013404369": "Stephen",
    "0011945743": "Steve",
    "0013418489": "Nuetzel",
    "0013397140": "Josiah",
    "0012210141": "Leah",
    "0012232222": "Bryan",
    "0012275501": "Jackson",
    "0012220641": "Angela",
    "0006932825": "Evie",
    "0011902832": "Elliott",
    "0012209728": "John",
    "0011832677": "Mark",
    "0008240867": "Sierra",
    "0006665661": "Neil",
    "0008261173": "Bobby",
    "0007187842": "Justin",
    "0006612341": "Lex",
    "0006667429": "Alex",
    "0006708413": "Rob",
    "0011754381": "Szalen",
    "0006936234": "Quinn",
    "0008258770": "Chan",
    "0013366767": "Ivan",
    "0013376652": "Melany",
    "0008273104": "Avery",
    "0011761141": "Jeremy",
    "0011842224": "Zane",
    "0013438458": "Spencer",
    "0012264973": "Will",
    "0011827780": "Troy",
    "0013392748": "Evan",
    "0012261433": "Lilly",
    "0011759791": "Heidi",
    "0012234458": "Rohan",
}

# The MASTER card is reserved for administration and special clock-out/re-entry actions.
# TRACKED_DAYS determines the weekdays that receive dedicated summary columns.
MASTER_TAG = "0007941155"
TRACKED_DAYS = {"Monday", "Tuesday", "Thursday", "Saturday"}

# =============================================================================
# ADMIN CONFIGURATION (persistent settings; not an activity backup)
# =============================================================================

# The primary JSON file stores admin assignments/settings. The encrypted role backup
# is deliberately separate so mentor and sub-team-lead assignments can be recovered.
ADMIN_CONFIG_FILE = "../../Documents/Code/rfid_admin_config.json"
# Encrypted, independent backup of mentor and sub-team-lead assignments.
ROLE_BACKUP_FILE = ADMIN_CONFIG_FILE + ".roles.enc"
ROLE_BACKUP_KEY_FILE = ADMIN_CONFIG_FILE + ".roles.key"
# Flask signs browser sessions with this secret. Set RFID_SESSION_SECRET in the
# environment to keep sessions valid across restarts; otherwise a new key is generated.
app.secret_key = os.environ.get("RFID_SESSION_SECRET") or secrets.token_hex(32)

TESTING_MODE = False
MENTOR_TAGS = set()
MENTOR_NAMES = {}
SUB_TEAM_LEAD_TAGS = set()
mentor_admin_until = 0
pending_admin_scan = None
admin_state_lock = threading.RLock()
admin_key_attempts = {}  # remote address -> recent failed-attempt timestamps


# Apply restrictive POSIX-style permissions where supported: directories 700, files 600.
def _secure_file_permissions(path, directory=False):
    """Restrict access where the operating system supports POSIX permissions."""
    try:
        os.chmod(path, 0o700 if directory else 0o600)
    except OSError:
        # Windows may not enforce POSIX mode bits; filesystem ACLs still apply.
        pass


# Return a Fernet cipher using the key stored beside the encrypted role backup.
# The key is created only when absent; replacing an existing key would make the backup unreadable.
def _get_role_backup_cipher():
    """Load or create the private encryption key used for the role backup."""
    key_dir = os.path.dirname(os.path.abspath(ROLE_BACKUP_KEY_FILE))
    os.makedirs(key_dir, mode=0o700, exist_ok=True)
    _secure_file_permissions(key_dir, directory=True)

    try:
        # Exclusive creation avoids replacing a key that already exists.
        fd = os.open(
            ROLE_BACKUP_KEY_FILE,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600
        )
    except FileExistsError:
        fd = None

    if fd is not None:
        try:
            with os.fdopen(fd, "wb") as key_file:
                key_file.write(Fernet.generate_key())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    _secure_file_permissions(ROLE_BACKUP_KEY_FILE)
    with open(ROLE_BACKUP_KEY_FILE, "rb") as key_file:
        key = key_file.read().strip()

    return Fernet(key)


# Serialize only privileged role assignments, encrypt them, then atomically replace
# the backup file. Writing to a temporary file first reduces the chance of a partial backup.
def save_role_backup():
    """
    Write an encrypted, separate backup containing mentor and sub-team-lead
    assignments. The encryption key is stored in its own restricted file.
    """
    # Store role names with their IDs so the backup can fully rebuild the admin lists.
    role_data = {
        "version": 1,
        "mentors": {
            str(tag): str(MENTOR_NAMES.get(tag, "Mentor (name not set)"))
            for tag in sorted(MENTOR_TAGS)
        },
        "sub_team_leads": {
            str(tag): str(USER_TAGS.get(tag, "Name not set"))
            for tag in sorted(SUB_TEAM_LEAD_TAGS)
        },
    }

    cipher = _get_role_backup_cipher()
    # Compact JSON reduces file size; Fernet provides authenticated encryption.
    encrypted_data = cipher.encrypt(
        json.dumps(role_data, separators=(",", ":")).encode("utf-8")
    )

    backup_dir = os.path.dirname(os.path.abspath(ROLE_BACKUP_FILE))
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    _secure_file_permissions(backup_dir, directory=True)

    # Write and fsync a temporary file before replacing the previous good backup.
    temp_path = ROLE_BACKUP_FILE + ".tmp"
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as backup_file:
        backup_file.write(encrypted_data)
        backup_file.flush()
        os.fsync(backup_file.fileno())

    _secure_file_permissions(temp_path)
    os.replace(temp_path, ROLE_BACKUP_FILE)
    _secure_file_permissions(ROLE_BACKUP_FILE)


# Restore mentor and sub-team-lead roles if the primary admin configuration is missing
# or damaged. Invalid ciphertext or an incompatible structure is reported to the caller.
def load_role_backup():
    """Restore mentor and sub-team-lead assignments from the encrypted backup."""
    global USER_TAGS, MENTOR_TAGS, MENTOR_NAMES, SUB_TEAM_LEAD_TAGS

    if not os.path.exists(ROLE_BACKUP_FILE):
        return False

    cipher = _get_role_backup_cipher()
    with open(ROLE_BACKUP_FILE, "rb") as backup_file:
        encrypted_data = backup_file.read()

    role_data = json.loads(cipher.decrypt(encrypted_data).decode("utf-8"))
    mentors = role_data.get("mentors", {})
    leads = role_data.get("sub_team_leads")
    # Current backups store lead names; older backups may contain only a list of IDs.
    if isinstance(leads, dict):
        restored_leads = {str(tag): str(name) for tag, name in leads.items()}
    else:
        # Compatibility with an earlier backup format that stored tag IDs only.
        old_lead_tags = role_data.get("sub_team_lead_tags", [])
        if not isinstance(old_lead_tags, list):
            raise ValueError("The encrypted role backup has an invalid format.")
        restored_leads = {str(tag): "Name not set" for tag in old_lead_tags}

    if not isinstance(mentors, dict):
        raise ValueError("The encrypted role backup has an invalid format.")

    MENTOR_NAMES = {str(tag): str(name) for tag, name in mentors.items()}
    MENTOR_TAGS = set(MENTOR_NAMES)
    SUB_TEAM_LEAD_TAGS = set(restored_leads)
    for tag, name in restored_leads.items():
        USER_TAGS[tag] = name
    return True


# Load the primary settings file and migrate older role formats when necessary.
# If loading fails, try the independent encrypted role backup as a recovery path.
def load_admin_config():
    global TESTING_MODE, USER_TAGS, MENTOR_TAGS, MENTOR_NAMES, SUB_TEAM_LEAD_TAGS
    try:
        with open(ADMIN_CONFIG_FILE, "r", encoding="utf-8") as f:
            config = json.load(f)
        saved_users = config.get("users")
        if isinstance(saved_users, dict):
            USER_TAGS = {str(tag): str(name) for tag, name in saved_users.items()}
        TESTING_MODE = bool(config.get("testing_mode", False))
        saved_mentors = config.get("mentors")
        if isinstance(saved_mentors, dict):
            MENTOR_NAMES = {str(tag): str(name) for tag, name in saved_mentors.items()}
            MENTOR_TAGS = set(MENTOR_NAMES)
        else:
            # Migrate older configs where mentor cards were stored as a list without names.
            MENTOR_TAGS = set(str(tag) for tag in config.get("mentor_tags", []))
            MENTOR_NAMES = {tag: "Mentor (name not set)" for tag in MENTOR_TAGS}
        SUB_TEAM_LEAD_TAGS = set(str(tag) for tag in config.get("sub_team_lead_tags", []))

        # Refresh the redundant encrypted copy after a successful primary load.
        try:
            save_role_backup()
        except Exception as backup_exc:
            print(f"[Role backup] Could not refresh encrypted backup: {backup_exc}")

    except FileNotFoundError:
        # If the primary admin file is missing, recover these privileged roles
        # from the separate encrypted backup instead of losing their assignments.
        try:
            if load_role_backup():
                print("[Role backup] Restored mentor and sub-team-lead roles from encrypted backup.")
        except (InvalidToken, OSError, ValueError, json.JSONDecodeError) as backup_exc:
            print(f"[Role backup] Recovery failed: {backup_exc}")
    except Exception as exc:
        print(f"[Admin config] Could not load {ADMIN_CONFIG_FILE}: {exc}")
        try:
            if load_role_backup():
                print("[Role backup] Restored mentor and sub-team-lead roles from encrypted backup.")
        except (InvalidToken, OSError, ValueError, json.JSONDecodeError) as backup_exc:
            print(f"[Role backup] Recovery failed: {backup_exc}")


# Persist the current users, roles, and test-mode setting. The temporary-file +
# os.replace pattern prevents readers from seeing a half-written JSON configuration.
def save_admin_config():
    config = {
        "users": USER_TAGS,
        "mentors": MENTOR_NAMES,
        "mentor_tags": sorted(MENTOR_TAGS),
        "sub_team_lead_tags": sorted(SUB_TEAM_LEAD_TAGS),
        "testing_mode": TESTING_MODE,
    }
    config_dir = os.path.dirname(os.path.abspath(ADMIN_CONFIG_FILE))
    os.makedirs(config_dir, mode=0o700, exist_ok=True)
    _secure_file_permissions(config_dir, directory=True)

    # Atomic replacement prevents a crash during JSON writing from corrupting the main config.
    temp_path = ADMIN_CONFIG_FILE + ".tmp"
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)
        f.flush()
        os.fsync(f.fileno())

    _secure_file_permissions(temp_path)
    os.replace(temp_path, ADMIN_CONFIG_FILE)
    _secure_file_permissions(ADMIN_CONFIG_FILE)

    # Keep the encrypted redundancy synchronized with every role change.
    save_role_backup()


# Populate in-memory role/settings variables before any terminal or web routes run.
load_admin_config()

# =============================================================================
# GOOGLE SHEETS CONNECTION
# =============================================================================

USE_SHEETS = False
sheet_log = None
sheet_live = None
sheet_summary = None


# Authenticate with the configured service-account file and locate/create the three
# worksheets used by the system. force=True is reserved for the admin test button.
def connect_to_sheets(force=False):
    global USE_SHEETS, sheet_log, sheet_live, sheet_summary, workbook, sheets_error_logged
    # Test mode is deliberately offline. Only the admin's explicit Test Connection
    # button may bypass this guard.
    if TESTING_MODE and not force:
        USE_SHEETS = False
        return False
    try:
        # Connecting is safe in testing mode; all export calls are gated below.
        # Keeping the connection available lets an admin turn testing mode off
        # without restarting the program.
        # These OAuth scopes allow the service account to read/write Sheets and Drive files.
        SCOPE = [
            "https://www.googleapis.com/auth/spreadsheets",
            "https://www.googleapis.com/auth/drive"
        ]
        CREDS = Credentials.from_service_account_file("credentials.json", scopes=SCOPE)
        client = gspread.authorize(CREDS)
        workbook = client.open("Kimai RFID Log")

        try:
            sheet_log = workbook.worksheet("Log")
        except:
            sheet_log = workbook.add_worksheet(title="Log", rows=5000, cols=10)
            sheet_log.append_row(["User", "Date", "Day", "Clock In", "Clock Out", "Duration"])

        try:
            sheet_live = workbook.worksheet("Live Status")
        except:
            sheet_live = workbook.add_worksheet(title="Live Status", rows=100, cols=5)
            sheet_live.append_row(["User", "Clocked In At", "Duration So Far", "Date", "Last Updated"])

        # Each calendar year gets its own summary worksheet.
        summary_tab_name = f"{season_year()} Season"
        try:
            sheet_summary = workbook.worksheet(summary_tab_name)
        except:
            sheet_summary = workbook.add_worksheet(title=summary_tab_name, rows=200, cols=10)
            sheet_summary.append_row([
                "User", "Mon", "Tue", "Thu", "Sat",
                "Other Days", "Total Days", "Total Hours"
            ])

        if not USE_SHEETS:
            add_log(f"SYSTEM — Google Sheets connected ({summary_tab_name})")
        USE_SHEETS = True
        sheets_error_logged = False
        return True

    except Exception as e:
        if not sheets_error_logged:
            add_log(f"ERROR — Google Sheets disabled: {e}")
            sheets_error_logged = True
        USE_SHEETS = False
        return False


# Initial connection will be handled in a thread to prevent startup hangs.


# =============================================================================
# GOOGLE SHEETS WRITE QUEUE
# -----------------------------------------------------------------------------
# All sheet writes go into a single queue processed by one background thread.
# Writes are spaced SHEETS_WRITE_DELAY seconds apart. If a 429 rate limit
# error is hit, the worker pauses SHEETS_RETRY_WAIT seconds and retries
# up to SHEETS_RETRY_LIMIT times before giving up on that write.
# The terminal always responds instantly — sheets catch up in the background.
# =============================================================================

sheets_queue = queue.Queue()


# Process queued Google Sheets operations one at a time. Serial writes avoid bursts;
# transient HTTP 429 rate limits are retried with a delay. This worker runs forever.
def sheets_worker():
    while True:
        try:
            fn = sheets_queue.get(timeout=1)
            # Each queued write is retried independently; a failed write does not kill the worker.
            for attempt in range(1, SHEETS_RETRY_LIMIT + 1):
                if TESTING_MODE or not USE_SHEETS:
                    break
                try:
                    fn()
                    break  # success — move on
                except gspread.exceptions.APIError as e:
                    if "429" in str(e):
                        if attempt < SHEETS_RETRY_LIMIT:
                            print(
                                f"[Sheets] Rate limited — waiting {SHEETS_RETRY_WAIT}s before retry {attempt}/{SHEETS_RETRY_LIMIT - 1}")
                            time.sleep(SHEETS_RETRY_WAIT)
                        else:
                            print(f"[Sheets] Gave up after {SHEETS_RETRY_LIMIT} attempts: {e}")
                    else:
                        print(f"[Sheets worker error] {e}")
                        break
                except Exception as e:
                    print(f"[Sheets worker error] {e}")
                    break
            sheets_queue.task_done()
            time.sleep(SHEETS_WRITE_DELAY)
        except queue.Empty:
            continue


# Queue a callable instead of contacting Google inside the RFID scan request.
# Writes are ignored while Sheets is unavailable or test mode is enabled.
def queue_sheet_write(fn):
    if USE_SHEETS and not TESTING_MODE:
        sheets_queue.put(fn)


# =============================================================================
# LOCAL BACKUP
# =============================================================================

# Append an IN/OUT event to a date-stamped CSV file. These files are the local
# recovery source when Google Sheets is offline; test mode intentionally skips them.
def log_local(user, action):
    if TESTING_MODE:
        return
    try:
        # One CSV per date makes it possible to recover activity from recent days.
        filename = f"backup_{datetime.date.today().isoformat()}.csv"
        with open(filename, "a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([user, action, datetime.datetime.now().isoformat()])
    except Exception as e:
        print("Local backup failed:", e)


# =============================================================================
# STATE
# =============================================================================

# Runtime attendance state (kept in memory while this process is running):
# active_timers marks currently clocked-in people; start_times stores their start time;
# daily_log prevents an ordinary second session after a person has clocked out.
active_timers = {}
daily_log = {}
start_times = {}
sound_queue = []
master_mode = False
last_clockout_time = None
sheets_error_logged = False

try:
    if not TESTING_MODE and os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r") as f:
            terminal_log = json.load(f)
        print(f"📋 Loaded {len(terminal_log)} previous log entries")
    else:
        terminal_log = []
except:
    terminal_log = []


# =============================================================================
# HELPERS
# =============================================================================

# Normalize a card number without converting it to int, which would remove leading zeroes.
def normalize_card_number(value):
    """Remove all whitespace and preserve leading zeros; only ASCII digits remain."""
    cleaned = re.sub(r"\s+", "", str(value or ""))
    if not re.fullmatch(r"[0-9]+", cleaned):
        raise ValueError("Card number must contain only digits (whitespace is ignored).")
    return cleaned


# Date/time helpers centralize formatting so logs and sheet entries stay consistent.
def today():
    return datetime.date.today().isoformat()


def today_display():
    return datetime.date.today().strftime("%b %d")


def timestamp():
    return datetime.datetime.now().strftime("%H:%M:%S")


def day_name():
    return datetime.datetime.now().strftime("%A")


def format_duration(seconds):
    hours = int(seconds // 3600)
    minutes = int((seconds % 3600) // 60)
    return f"{hours}h {minutes:02d}m"


# Add seconds to a saved duration such as "2h 15m" and return the same display format.
def add_duration_seconds(existing_str, new_seconds):
    try:
        parts = existing_str.replace("h", "").replace("m", "").split()
        existing_seconds = int(parts[0]) * 3600 + int(parts[1]) * 60
    except:
        existing_seconds = 0
    return format_duration(existing_seconds + new_seconds)


# Save only the most recent 200 terminal messages to the local JSON log.
def save_log():
    if TESTING_MODE:
        return
    try:
        with open(LOG_FILE, "w") as f:
            json.dump(terminal_log[-200:], f)
    except:
        pass


# Send a message to all terminal consumers: console, in-memory browser log, disk,
# and optionally the browser sound queue.
def add_log(message, sound=None):
    line = f"[{timestamp()}] {message}"
    terminal_log.append(line)
    print(line)
    if len(terminal_log) > 200:
        terminal_log.pop(0)
    save_log()
    if sound:
        sound_queue.append(sound)


# =============================================================================
# CLOCK IN / CLOCK OUT
# =============================================================================

# Start a user's attendance timer, write a local IN event, queue sheet updates,
# and notify the terminal. The daily_log guard blocks an additional session that day.
def clock_in(user):
    key = f"{user}_{today()}"
    if key in daily_log:
        add_log(f"ERROR: {user} is already clocked out for today", sound="out")
        return

    active_timers[user] = True
    start_times[user] = datetime.datetime.now()
    daily_log[key] = True

    log_local(user, "IN")

    _user = user
    _today = today()
    _day = day_name()
    _time_str = datetime.datetime.now().strftime("%H:%M:%S")

    queue_sheet_write(lambda: _log_clockin_to_sheet(_user, _today, _day, _time_str))
    queue_sheet_write(lambda: _update_live_status_now())

    add_log(f"{user} — CLOCKED IN", sound="in")


# Stop an active timer and calculate elapsed time. override_time is used by the
# midnight watcher to back-date an automatic clock-out without changing normal behavior.
def clock_out(user, override_time=None):
    global last_clockout_time

    if user not in active_timers:
        return

    now_dt = override_time if override_time else datetime.datetime.now()
    clock_in_dt = start_times.get(user)

    duration_seconds = 0
    if clock_in_dt:
        if now_dt < clock_in_dt:
            now_dt = clock_in_dt
        duration_seconds = (now_dt - clock_in_dt).total_seconds()
        del start_times[user]

    del active_timers[user]

    if override_time is None:
        last_clockout_time = now_dt

    log_local(user, "OUT")

    _user = user
    _today = today()
    _day = day_name()
    _dur_secs = duration_seconds
    _now_dt = now_dt

    queue_sheet_write(lambda: _log_clockout_to_sheet(_user, _today, _day, _dur_secs, _now_dt))
    queue_sheet_write(lambda: _update_season_summary(_user, _dur_secs))
    queue_sheet_write(lambda: _update_live_status_now())

    add_log(f"{user} — CLOCKED OUT ({format_duration(duration_seconds)})", sound="out")


# MASTER action: end every active session and leave master mode. A snapshot of keys
# is used because clock_out removes entries from active_timers while this loop runs.
def clock_out_all():
    global master_mode
    master_mode = False
    add_log("MASTER CARD — Clocking out all active timers.", sound="master")
    for u in list(active_timers.keys()):
        clock_out(u)
        key = f"{u}_{today()}"
        if key in daily_log:
            del daily_log[key]


# =============================================================================
# GOOGLE SHEETS — LOG TAB
# =============================================================================

# Add a new, still-open attendance row to the Google Sheets Log worksheet.
def _log_clockin_to_sheet(user, today_str, day_str, time_str):
    if sheet_log is None:
        return
    try:
        sheet_log.append_row([user, today_str, day_str, time_str, "", ""])
    except Exception as e:
        raise e


# Find the most recent matching open row and fill in its clock-out time/duration.
# If there is no open row (for example, after a recovery edge case), append a fallback row.
def _log_clockout_to_sheet(user, today_str, day_str, duration_seconds, out_dt):
    if sheet_log is None:
        return
    try:
        clock_out_time = out_dt.strftime("%H:%M:%S")
        duration_str = format_duration(duration_seconds)
        all_rows = sheet_log.get_all_values()
        for i, row in enumerate(reversed(all_rows)):
            row_index = len(all_rows) - i
            if row[0] == user and row[1] == today_str and len(row) >= 5 and row[4] == "":
                sheet_log.update_cell(row_index, 5, clock_out_time)
                sheet_log.update_cell(row_index, 6, duration_str)
                return
        sheet_log.append_row([user, today_str, day_str, "", clock_out_time, duration_str])
    except Exception as e:
        raise e


# =============================================================================
# GOOGLE SHEETS — LIVE STATUS TAB
# =============================================================================

# Rebuild the Live Status worksheet from a snapshot of active timers.
# The sheet is cleared first so people who have clocked out no longer appear.
def _update_live_status_now():
    if sheet_live is None:
        return
    try:
        # Copy shared dictionaries before building the sheet rows, avoiding mutation during iteration.
        timers_snapshot = list(active_timers.keys())
        starts_snapshot = dict(start_times)

        sheet_live.resize(rows=1)
        sheet_live.resize(rows=100)

        now_dt = datetime.datetime.now()
        updated = now_dt.strftime("%H:%M:%S")

        if not timers_snapshot:
            sheet_live.append_row(["— All clocked out —", "", "", today(), updated])
            return

        for user in timers_snapshot:
            clock_in_dt = starts_snapshot.get(user)
            if clock_in_dt:
                elapsed = (now_dt - clock_in_dt).total_seconds()
                duration_so_far = format_duration(elapsed)
                clock_in_str = clock_in_dt.strftime("%H:%M:%S")
            else:
                duration_so_far = ""
                clock_in_str = ""
            sheet_live.append_row([user, clock_in_str, duration_so_far, today(), updated])

    except Exception as e:
        raise e


# =============================================================================
# GOOGLE SHEETS — SEASON SUMMARY TAB
# =============================================================================

# Update the user's season row: add the attendance date to the correct weekday/other
# column and increment total days and total hours. The season start date is respected.
def _update_season_summary(user, duration_seconds):
    if sheet_summary is None:
        return
    if not in_season():
        add_log(f"Note: {user} clocked out before season start — not in season summary")
        return

    try:
        day = day_name()
        date_label = today_display()
        # Column numbers are 1-based in the Google Sheets API; Sunday/Wednesday/Friday
        # and any other day are grouped into the "Other Days" column.
        day_col = {"Monday": 2, "Tuesday": 3, "Thursday": 4, "Saturday": 5}
        all_rows = sheet_summary.get_all_values()

        found_row = None
        found_index = None
        for i, row in enumerate(all_rows[1:], start=2):
            if row[0] == user:
                found_row = row
                found_index = i
                break

        if found_row is None:
            new_row = [user, "", "", "", "", "", 1, format_duration(duration_seconds)]
            if day in day_col:
                new_row[day_col[day] - 1] = date_label
            else:
                new_row[5] = date_label
            sheet_summary.append_row(new_row)
        else:
            if day in day_col:
                col_idx = day_col[day]
                existing_dates = found_row[col_idx - 1] if len(found_row) >= col_idx else ""
                updated_dates = f"{existing_dates}, {date_label}".strip(", ") if existing_dates else date_label
                sheet_summary.update_cell(found_index, col_idx, updated_dates)
            else:
                existing_other = found_row[5] if len(found_row) > 5 else ""
                updated_other = f"{existing_other}, {date_label}".strip(", ") if existing_other else date_label
                sheet_summary.update_cell(found_index, 6, updated_other)

            existing_days = int(found_row[6]) if len(found_row) > 6 and found_row[6].isdigit() else 0
            sheet_summary.update_cell(found_index, 7, existing_days + 1)

            existing_total = found_row[7] if len(found_row) > 7 else "0h 00m"
            sheet_summary.update_cell(found_index, 8, add_duration_seconds(existing_total, duration_seconds))

    except Exception as e:
        raise e


# =============================================================================
# MIDNIGHT AUTO-CLOCKOUT
# =============================================================================

# Background safety net: shortly after midnight, close any timers still running.
# Prefer the last known clock-out time; otherwise use the configured fallback hour.
def midnight_watcher():
    global last_clockout_time
    while True:
        now_dt = datetime.datetime.now()
        # Calculate tomorrow at 00:00:05 so the current date has fully rolled over.
        next_midnight = (now_dt + datetime.timedelta(days=1)).replace(
            hour=0, minute=0, second=5, microsecond=0
        )
        time.sleep((next_midnight - now_dt).total_seconds())

        if active_timers:
            if last_clockout_time is not None:
                override_dt = last_clockout_time
                override_label = override_dt.strftime("%H:%M:%S")
                add_log(
                    f"MIDNIGHT — Auto-clocking out {len(active_timers)} timer(s), "
                    f"back-filled to last clock-out time: {override_label}.",
                    sound="master"
                )
            else:
                override_dt = now_dt.replace(
                    hour=MIDNIGHT_FALLBACK_HOUR,
                    minute=MIDNIGHT_FALLBACK_MINUTE,
                    second=0, microsecond=0
                )
                override_label = override_dt.strftime("%H:%M:%S")
                add_log(
                    f"MIDNIGHT — Auto-clocking out {len(active_timers)} timer(s), "
                    f"using fallback time: {override_label}.",
                    sound="master"
                )

            for u in list(active_timers.keys()):
                clock_out(u, override_time=override_dt)
        else:
            add_log("MIDNIGHT — No active timers.")

        last_clockout_time = None


# =============================================================================
# GOOGLE SHEETS SYNC (OFFLINE RECOVERY)
# =============================================================================

# Recover completed attendance sessions from recent local CSV backups. The session
# start key (user, date, clock-in time) is compared with the sheet to avoid duplicate exports.
def check_and_sync_sheets():
    """Find missing sessions in the last two CSV files and sync to Google Sheets."""
    if TESTING_MODE:
        return

    # Try to connect if offline
    if not USE_SHEETS:
        connect_to_sheets()
    if TESTING_MODE or not USE_SHEETS:
        return

    try:
        # 1. Get the two most recent CSV files
        csv_files = sorted(glob.glob("backup_*.csv"), reverse=True)[:2]
        if not csv_files:
            return

        # 2. Collect all rows from these files and sort by timestamp
        all_csv_rows = []
        for cf in csv_files:
            try:
                with open(cf, "r", encoding="utf-8") as f:
                    reader = csv.reader(f)
                    for row in reader:
                        if len(row) >= 3:
                            all_csv_rows.append(row)
            except Exception as e:
                print(f"[Sync] Could not read {cf}: {e}")

        if not all_csv_rows:
            return

        all_csv_rows.sort(key=lambda x: x[2])  # Sort by ISO timestamp string

        # 3. Identify completed sessions (IN + OUT)
        sessions = []
        # Match each OUT event with the most recent IN event for the same user.
        current_ins = {}  # user -> in_ts
        for row in all_csv_rows:
            user, action, ts_str = row[0], row[1], row[2]
            try:
                ts = datetime.datetime.fromisoformat(ts_str)
                if action == "IN":
                    current_ins[user] = ts
                elif action == "OUT" and user in current_ins:
                    in_ts = current_ins.pop(user)
                    dur_secs = (ts - in_ts).total_seconds()
                    sessions.append({
                        "user": user,
                        "date": in_ts.date().isoformat(),
                        "day": in_ts.strftime("%A"),
                        "in": in_ts.strftime("%H:%M:%S"),
                        "out": ts.strftime("%H:%M:%S"),
                        "duration": format_duration(dur_secs),
                        "dur_secs": dur_secs
                    })
            except Exception as e:
                print(f"[Sync] Row error: {e}")

        if not sessions:
            return

        # 4. Fetch existing log from sheet to cross-reference
        if sheet_log is None:
            return
        sheet_rows = sheet_log.get_all_values()
        # A set gives constant-time checks for whether a session already exists in Sheets.
        existing_keys = set()
        for r in sheet_rows[1:]:
            if len(r) >= 4:
                existing_keys.add((r[0], r[1], r[3]))  # User, Date, Clock In

        # 5. Export missing sessions
        sync_count = 0
        for s in sessions:
            key = (s["user"], s["date"], s["in"])
            if key not in existing_keys:
                _user = s["user"]
                _date = s["date"]
                _day = s["day"]
                _in = s["in"]
                _out = s["out"]
                _dur = s["duration"]
                _ds = s["dur_secs"]

                print(f"[Sync] Exporting missing session for {_user} on {_date} {_in}")
                queue_sheet_write(lambda u=_user, d=_date, dy=_day, i=_in, o=_out, dr=_dur:
                                  sheet_log.append_row([u, d, dy, i, o, dr]))
                queue_sheet_write(lambda u=_user, ds=_ds: _update_season_summary(u, ds))

                existing_keys.add(key)
                sync_count += 1

        if sync_count > 0:
            add_log(f"SYSTEM — Synced {sync_count} offline sessions to Google Sheets.")

    except Exception as e:
        print(f"[Sync error] {e}")


# Run one recovery sync after startup, then repeat once per hour.
def sync_worker_loop():
    """Background thread that runs the sync every hour."""
    # Do not contact Google at all while test mode is active.
    time.sleep(10)  # Give the local web server time to start
    if not TESTING_MODE:
        try:
            check_and_sync_sheets()
        except Exception as exc:
            print(f"[Sync] Startup sync skipped: {exc}")

    while True:
        # Wait 1 hour (3600 seconds) between checks
        time.sleep(3600)
        if not TESTING_MODE:
            try:
                check_and_sync_sheets()
            except Exception as exc:
                print(f"[Sync] Scheduled sync skipped: {exc}")


# =============================================================================
# PROCESS TAG
# =============================================================================

# Automatically leave MASTER re-entry mode if no follow-up card is scanned in time.
def master_mode_timeout():
    global master_mode
    time.sleep(MASTER_MODE_TIMEOUT)
    if master_mode:
        master_mode = False
        add_log("MASTER CARD — Mode exited. No card scanned in time.", sound="master")


# Main RFID decision tree. Priority order matters: pending admin assignment scan,
# mentor authorization, MASTER behavior, then ordinary team-member clock-in/out.
def process_tag(tag):
    global master_mode, mentor_admin_until, pending_admin_scan
    tag = tag.strip()
    if not tag:
        return

    # An admin panel can arm the next physical RFID scan for card assignment.
    # If the admin dashboard is waiting to assign a card, consume this scan for
    # assignment instead of treating it as a clock-in/out event.
    with admin_state_lock:
        if pending_admin_scan is not None:
            pending_admin_scan["tag"] = tag
            pending_admin_scan["captured_at"] = time.time()
            add_log("ADMIN — RFID card captured for assignment.", sound="master")
            return

    # Mentor cards grant web-admin access and never clock in/out.
    if tag in MENTOR_TAGS:
        mentor_admin_until = time.time() + 120
        add_log("MENTOR CARD — ADMIN ACCESS GRANTED for 2 minutes.", sound="master")
        return

    if tag == MASTER_TAG:
        # MASTER also grants web-admin access while preserving its original
        # master clock-out / re-entry behavior.
        mentor_admin_until = time.time() + 120
        if master_mode:
            clock_out_all()
        else:
            master_mode = True
            add_log(
                "MASTER CARD — Mode entered. Tap a person's card to grant re-entry, "
                "or tap the master card again to clock everyone out.",
                sound="master"
            )
            threading.Thread(target=master_mode_timeout, daemon=True).start()
        # Keep this as the final log line so the terminal browser redirects.
        add_log("MASTER CARD — ADMIN ACCESS GRANTED for 2 minutes.", sound="master")
        return

    if tag not in USER_TAGS:
        return

    user = USER_TAGS[tag]

    if master_mode:
        key = f"{user}_{today()}"
        if key in daily_log:
            del daily_log[key]
        master_mode = False
        add_log(f"MASTER CARD — Re-entry granted for {user}.", sound="master")
        clock_in(user)
        return

    # For an ordinary assigned card, scanning toggles between clock-in and clock-out.
    if user in active_timers:
        clock_out(user)
    else:
        clock_in(user)


# The terminal page is served as an embedded HTML document. Its browser JavaScript
# captures scanner keystrokes, polls Flask for log updates, and plays status sounds.
# =============================================================================
# WEB TERMINAL
# =============================================================================

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>RFID Terminal</title>
    <style>
        /* Terminal layout, color palette, event colors, animations, and small-screen sizing. */
        * { margin: 0; padding: 0; box-sizing: border-box; }
        :root { --bg:#090d0a; --panel:#111a14; --border:#254a30; --green:#8cff9e; --muted:#94aa99; }
        body {
            background: radial-gradient(ellipse at top, #101b13 0%, var(--bg) 58%);
            color: #d8ffe0; font-family: Arial, sans-serif; font-size: 32pt;
            height: 100vh; overflow: hidden; cursor: none;
        }
        #header {
            height: auto; min-height: 80px; padding: 10px 24px; background: rgba(17,26,20,.94);
            border-bottom: 1px solid var(--border); color: var(--green);
            font-size: 20pt; letter-spacing: 1.5px; display:flex;
            justify-content:space-between; align-items:center;
        }
        #header a { color:var(--green)!important; text-decoration:none; background:#174d27;
            border:1px solid #327b45; padding:10px 18px; border-radius:8px; letter-spacing:.5px; font-size: 18pt; }
        #header a:hover { background:#216637; }
        #terminal {
            margin: 22px auto; width:min(1400px, calc(100% - 36px));
            height:calc(100vh - 140px); padding:22px 26px;
            overflow-y:auto; display:flex; flex-direction:column; justify-content:flex-end;
            background:rgba(17,26,20,.92); border:1px solid var(--border);
            border-radius:14px; box-shadow:0 12px 35px rgba(0,0,0,.25);
        }
        #log-lines { width:100%; }
        .line { padding:8px 0; line-height:1.4; opacity:0; animation:fadein .25s forwards; }
        .line.in { color:#8cff9e; }
        .line.out { color:#ffad83; }
        .line.error { color:#ff7777; }
        .line.master { color:#82dfff; }
        .line.info { color:#8da596; }
        @keyframes fadein { from{opacity:0;transform:translateY(3px)} to{opacity:1;transform:translateY(0)} }
        #hidden-input { position:fixed;top:-9999px;left:-9999px;opacity:0;width:1px;height:1px; }
        #cursor { display:inline-block;width:12px;height:35px;background:var(--green);
            animation:blink 1s step-end infinite;vertical-align:middle;margin-left:6px;border-radius:2px; }
        @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0} }
        #watermark { position:fixed;right:18px;bottom:12px;color:#78917d;
            font-size:11px;letter-spacing:.35px;opacity:.72;pointer-events:none;
            text-shadow:0 1px 3px #000;z-index:2; }
        @media(max-width:600px){ #header{padding:0 12px;font-size:11px}#terminal{width:calc(100% - 18px);margin:10px auto;height:calc(100vh - 82px);padding:14px}#watermark{font-size:10px;right:10px;bottom:7px}}
    </style>
</head>
<body>
<!-- Header shows the system status, local clock, and link to the admin page. -->
<div id="header">
    <span>RFID TIME TRACKING SYSTEM <span id="status-tag" style="margin-left:20px; font-size:16pt; border:1px solid; padding:4px 12px; border-radius:8px; vertical-align:middle; display:none;"></span></span>
    <span><span id="clock"></span> &nbsp; <a href="/admin">ADMIN PANEL</a></span>
</div>
<div id="terminal">
    <div id="log-lines"></div>
    <div class="line info">— SYSTEM READY — SCAN CARD TO BEGIN <span id="cursor"></span></div>
</div>
<div id="watermark">Developed and Maintained by Oliver Hunt</div>
<input id="hidden-input" type="text" autocomplete="off" />
<!-- Hidden keyboard-authentication dialog; shown by Ctrl+Alt+M. -->
<div id="key-admin-overlay" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.94);z-index:50;align-items:center;justify-content:center;padding:20px">
  <div style="width:min(520px,100%);border:1px solid #00a832;background:#050805;box-shadow:0 0 35px #003b13;padding:24px;color:#00ff41;font-family:'Courier New',monospace">
    <div style="letter-spacing:3px;color:#008c2b;font-size:12px">SECURE ADMIN AUTHENTICATION</div>
    <h2 style="font-size:20px;font-weight:normal;margin:18px 0 8px">MASTER OVERRIDE</h2>
    <p style="color:#6ca77a;font-size:13px">Enter the MASTER card number to request admin access.</p>
    <form id="key-admin-form">
      <input id="master-number" inputmode="numeric" autocomplete="off" placeholder="MASTER CARD NUMBER"
        style="width:100%;margin:12px 0;background:#020402;border:1px solid #17612b;color:#00ff41;padding:13px;font:16px 'Courier New',monospace;outline:none">
      <div style="display:flex;gap:10px">
        <button type="submit" style="background:#063b16;color:#00ff41;border:1px solid #00a832;padding:10px 16px;font:13px 'Courier New',monospace;cursor:pointer">AUTHENTICATE</button>
        <button type="button" id="cancel-key-admin" style="background:#090d09;color:#77977d;border:1px solid #31513a;padding:10px 16px;font:13px 'Courier New',monospace;cursor:pointer">CANCEL [ESC]</button>
      </div>
    </form>
    <div id="key-admin-message" style="min-height:20px;margin-top:12px;color:#ff5555;font-size:12px"></div>
  </div>
</div>

<script>
    const input    = document.getElementById('hidden-input');
    const logLines = document.getElementById('log-lines');
    let buffer = '', lastLines = [];

    const AudioContext = window.AudioContext || window.webkitAudioContext;
    let audioCtx = null;

    // Create the Web Audio context only when a sound is first needed.
    function getAudioCtx() {
        if (!audioCtx) audioCtx = new AudioContext();
        return audioCtx;
    }

    // Generate a short sine-wave tone using the browser audio API.
    function beep(freq, duration, volume = 0.3) {
        try {
            const ctx  = getAudioCtx();
            const osc  = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.frequency.value = freq;
            osc.type = 'sine';
            gain.gain.setValueAtTime(volume, ctx.currentTime);
            gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + duration / 1000);
            osc.start(ctx.currentTime);
            osc.stop(ctx.currentTime + duration / 1000);
        } catch(e) {}
    }

    function soundIn()     { beep(880, 120); setTimeout(() => beep(1100, 180), 130); }
    function soundOut()    { beep(660, 120); setTimeout(() => beep(440,  200), 130); }
    function soundMaster() { beep(550, 100); setTimeout(() => beep(550, 100), 120); setTimeout(() => beep(550, 200), 240); }

    // Map server event labels to the distinct sounds used by the terminal.
    function playSound(type) {
        if (type === 'in')     soundIn();
        if (type === 'out')    soundOut();
        if (type === 'master') soundMaster();
    }

    // RFID readers behave like keyboards, so keep the hidden input focused unless
    // the keyboard-authentication dialog is open.
    function keepFocus() { const overlay = document.getElementById('key-admin-overlay'); if (!overlay || overlay.style.display !== 'flex') input.focus(); }
    document.addEventListener('click', keepFocus);
    document.addEventListener('keydown', keepFocus);
    keepFocus();

    // Display the browser's local time in the terminal header.
    function updateClock() {
        document.getElementById('clock').textContent = new Date().toLocaleTimeString();
    }
    setInterval(updateClock, 1000);
    updateClock();

    // Buffer characters sent by the RFID reader until Enter marks the end of a scan.
    input.addEventListener('keydown', function(e) {
        if (e.key === 'Enter') {
            const tag = buffer.trim();
            buffer = ''; input.value = '';
            if (tag) sendTag(tag);
        } else {
            buffer += e.key === 'Backspace' ? '' : (e.key.length === 1 ? e.key : '');
        }
    });

    // Send the captured card number to Flask; the server processes it in a worker thread.
    function sendTag(tag) {
        fetch('/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ tag: tag })
        });
    }

    // Poll for new terminal messages, sound events, and Google Sheets connection status.
    // The next poll is scheduled after the current request finishes.
    function pollLog() {
        fetch('/log')
            .then(r => r.json())
            .then(data => {
                const lines  = data.lines;
                const sounds = data.sounds;
                const online = data.online;

                const statusTag = document.getElementById('status-tag');
                if (online) {
                    statusTag.textContent = 'ONLINE';
                    statusTag.style.display = 'inline-block';
                    statusTag.style.borderColor = '#8cff9e';
                    statusTag.style.color = '#8cff9e';
                    statusTag.style.background = 'rgba(13, 50, 20, 0.5)';
                } else {
                    statusTag.textContent = 'OFFLINE' + (data.testing_mode ? ' · TEST MODE' : '');
                    statusTag.style.display = 'inline-block';
                    statusTag.style.borderColor = '#ff8c8c';
                    statusTag.style.color = '#ff8c8c';
                    statusTag.style.background = 'rgba(50, 13, 13, 0.5)';
                }

                if (sounds && sounds.length > 0) sounds.forEach(s => playSound(s));
                if (lines.length && (lines[lines.length - 1].includes('MENTOR CARD — ADMIN ACCESS GRANTED') || lines[lines.length - 1].includes('MASTER CARD — ADMIN ACCESS GRANTED'))) {
                    window.location.href = '/admin';
                    return;
                }

                const changed = lines.length !== lastLines.length ||
                                lines[lines.length-1] !== lastLines[lastLines.length-1];
                if (changed) {
                    renderLines(lines);
                    lastLines = lines;
                }
            })
            .catch(() => {})
            .finally(() => setTimeout(pollLog, 500));
    }

    // Rebuild the visible terminal log and scroll to the newest message.
    function renderLines(lines) {
        logLines.innerHTML = '';
        lines.forEach(line => {
            const div = document.createElement('div');
            div.className = 'line ' + getClass(line);
            div.textContent = line;
            logLines.appendChild(div);
        });
        logLines.scrollTop = logLines.scrollHeight;
    }

    // Assign a CSS class based on the message type so events use different colors.
    function getClass(line) {
        if (line.includes('CLOCKED IN'))                          return 'in';
        if (line.includes('CLOCKED OUT'))                         return 'out';
        if (line.includes('ERROR') || line.includes('UNKNOWN'))   return 'error';
        if (line.includes('MASTER') || line.includes('MIDNIGHT')) return 'master';
        return 'info';
    }

    // Ctrl+Alt+M opens the keyboard fallback for MASTER-card authentication.
    const keyOverlay = document.getElementById('key-admin-overlay');
    const masterNumber = document.getElementById('master-number');
    // Keyboard fallback: show the MASTER-number dialog and focus its input.
    function openKeyAdmin() {
        keyOverlay.style.display = 'flex';
        masterNumber.value = '';
        document.getElementById('key-admin-message').textContent = '';
        masterNumber.focus();
    }
    // Hide the dialog and return focus to the RFID scanner input.
    function closeKeyAdmin() {
        keyOverlay.style.display = 'none';
        input.focus();
    }
    document.addEventListener('keydown', function(e) {
        if (e.ctrlKey && e.altKey && e.key.toLowerCase() === 'm') {
            e.preventDefault();
            openKeyAdmin();
        } else if (e.key === 'Escape' && keyOverlay.style.display === 'flex') {
            closeKeyAdmin();
        }
    });
    document.getElementById('cancel-key-admin').addEventListener('click', closeKeyAdmin);
    document.getElementById('key-admin-form').addEventListener('submit', async function(e) {
        e.preventDefault();
        const message = document.getElementById('key-admin-message');
        try {
            const response = await fetch('/admin/key-auth', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({master_number: masterNumber.value.trim()})
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || 'Access denied');
            window.location.href = '/admin';
        } catch (err) {
            message.textContent = err.message;
            masterNumber.select();
        }
    });

    pollLog();
</script>
</body>
</html>
"""


# Render the main RFID terminal page in the browser.
@app.route("/")
def terminal():
    return render_template_string(HTML)


# Main admin dashboard: controls test mode/Sheets, assigns cards, and displays role lists.
# Its JavaScript talks to the protected /admin/* JSON endpoints below.
ADMIN_HTML = r"""<!doctype html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'><title>RFID Admin Panel</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#090d0a;color:#d8ffe0;font:15px Arial,sans-serif}.wrap{max-width:1100px;margin:28px auto;padding:0 16px}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-top:18px}.card{background:#111a14;border:1px solid #254a30;border-radius:12px;padding:18px}.card h2{margin:0 0 12px;color:#8cff9e;font-size:18px}button,input,select{font:inherit;border-radius:7px;padding:10px;border:1px solid #396b45;background:#080e0a;color:#e5ffea}button{background:#12632c;cursor:pointer}button.danger{background:#812b25;border-color:#a94c43}.manual-entry-button{background:#174d78;border-color:#3988c2;color:#fff;font-weight:700}.card-entry-actions button{min-height:42px}input,select{width:100%;margin:6px 0 10px}.row{display:flex;gap:8px;flex-wrap:wrap}.status{padding:10px;border-radius:8px;background:#17251a;margin:10px 0}.on{color:#ffda7a}.off{color:#8cff9e}.muted{color:#94aa99;font-size:13px}.user{display:flex;justify-content:space-between;gap:12px;align-items:center;border-top:1px solid #26382b;padding:9px 0}.user small{display:block;color:#91a898}.tag{font-family:monospace}.message{min-height:22px;color:#9dffae;margin-top:8px}a{color:#9dffae}
</style></head><body><div class='wrap'><div class='top'><div><h1>RFID Admin Panel</h1><div class='muted'>Card-authenticated administration. MASTER and mentor cards only.</div></div><div class='row'><a href='/'>Terminal</a><a href='/admin/logout'>Exit admin</a></div></div>
<!-- Dashboard cards: runtime mode, Sheets connection, card assignment, and role lists. -->
<div class='grid'>
<section class='card'><h2>Testing mode</h2><div id='testingStatus' class='status'>Loading…</div><p class='muted'>When enabled, Google Sheets exports and activity backup files are disabled.</p><button id='testingButton' onclick='toggleTesting()'>Loading…</button></section>
<section class='card'><h2>Google Sheets</h2><div id='sheetsStatus' class='status'>Loading…</div><p class='muted'>Connection status for automatic logging. If disconnected, sessions will be backed up locally.</p><button id='testSheetsButton' onclick='testConnection()'>Test Connection</button></section>
<section class='card'><h2>Add / assign card</h2><p class='muted'>Choose a role, scan a card, or press Ctrl+Alt+M to type its card number. Then enter the person's name. Team members and sub-team leads can clock in/out. Mentors can open this admin panel.</p><select id='cardRole'><option value='team_member'>Team Member</option><option value='sub_team_lead'>Sub-Team Lead</option><option value='mentor'>Mentor</option></select><div class='row card-entry-actions'>
<button type='button' onclick='prepareScan()'>SCAN CARD</button>
<button type='button' class='manual-entry-button' onclick='openManualCardEntry()'>TYPE CARD NUMBER (CTRL + ALT + M)</button>
</div>
<div class='muted' style='margin-top:6px'>Manual entry: press Ctrl + Alt + M while this admin page is open, or click the green button above.</div>
<div id='scanStatus' class='status'>No scan pending.</div><input id='personName' placeholder='Person name (required for all roles)' maxlength='80' required><button onclick='saveCard()'>Save card assignment</button></section>
<section class='card'><h2>Global List (All Roles)</h2><div id='teamList'>Loading…</div></section>
<section class='card'><h2>Sub-Team Leads</h2><div id='leadList'>Loading…</div></section>
<section class='card'><h2>Mentors</h2><div id='mentorList'>Loading…</div></section>
</div><div id='message' class='message' role='status'></div></div><input id='adminScanner' autocomplete='off' aria-label='RFID scanner input' style='position:fixed;left:-10000px;top:-10000px;opacity:0'>
<!-- Manual card-entry dialog used when a physical reader scan is not convenient. -->
<div id='manualCardOverlay' style='display:none;position:fixed;inset:0;background:rgba(0,0,0,.88);z-index:20;align-items:center;justify-content:center;padding:20px'>
  <div style='width:min(460px,100%);background:#071009;border:1px solid #38a653;border-radius:12px;padding:22px;box-shadow:0 0 28px #123b1d'>
    <h2 style='color:#8cff9e;margin-top:0'>Enter RFID card number</h2>
    <p class='muted'>Type the card's number exactly as the RFID reader would send it. Then save the selected role and name.</p>
    <form id='manualCardForm'><input id='manualCardNumber' autocomplete='off' type='text' inputmode='numeric' maxlength='128' placeholder='RFID CARD NUMBER (WHITESPACE IGNORED)'>
      <div class='row'><button type='submit'>Use this card</button><button type='button' onclick='closeManualCardEntry()' class='danger'>Cancel [ESC]</button></div>
    </form><div id='manualCardMessage' class='message'></div>
  </div>
</div>
<script>
// Browser-side admin state: capturedTag is the card awaiting assignment; statusTimer
// polls for a reader scan; cardBuffer collects keystrokes sent by the RFID reader.
let capturedTag=null,statusTimer=null,cardBuffer='';const scanner=document.getElementById('adminScanner');scanner.focus();
const manualCardOverlay=document.getElementById('manualCardOverlay');
const manualCardNumber=document.getElementById('manualCardNumber');
// Open and close the manual card-number dialog used when no physical scan is available.
function openManualCardEntry(){manualCardOverlay.style.display='flex';manualCardNumber.value='';document.getElementById('manualCardMessage').textContent='';manualCardNumber.focus();}
function closeManualCardEntry(){manualCardOverlay.style.display='none';scanner.focus();}
document.addEventListener('keydown',e=>{if(e.ctrlKey&&e.altKey&&e.key.toLowerCase()==='m'){e.preventDefault();e.stopPropagation();openManualCardEntry();}else if(e.key==='Escape'&&manualCardOverlay.style.display==='flex'){e.preventDefault();closeManualCardEntry();}},true);
document.getElementById('manualCardForm').addEventListener('submit',e=>{e.preventDefault();const tag=manualCardNumber.value.replace(/\s+/g,'');if(!/^[0-9]+$/.test(tag)){document.getElementById('manualCardMessage').textContent='Enter digits only for the card number.';manualCardNumber.focus();return;}capturedTag=tag;document.getElementById('scanStatus').textContent='Manually entered card: '+tag;msg('Card number entered. Choose the role/name and save the assignment.');closeManualCardEntry();});
// Capture raw RFID-reader keystrokes on the admin page and submit them to the scan endpoint.
scanner.addEventListener('keydown',e=>{if(e.key==='Enter'){const tag=cardBuffer.trim();cardBuffer='';if(tag)fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tag})});}else if(e.key==='Backspace'){cardBuffer=cardBuffer.slice(0,-1);}else if(e.key.length===1){cardBuffer+=e.key;}});
// Shared JSON request helper. It throws a readable error for unsuccessful HTTP responses.
async function api(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||'Request failed');return d}function msg(t){document.getElementById('message').textContent=t}function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
// Refresh all dashboard status indicators and role lists from the server.
async function refresh(){try{const d=await api('/admin/state');document.getElementById('testingStatus').innerHTML=d.testing_mode?'<b class="on">TESTING MODE ON</b>':'<b class="off">NORMAL MODE</b>';document.getElementById('testingButton').textContent=d.testing_mode?'Turn testing mode OFF':'Turn testing mode ON';document.getElementById('sheetsStatus').innerHTML=d.sheets_connected?'<b class="off">CONNECTED</b>':'<b class="danger" style="color:#ff7777">DISCONNECTED</b>';const render=(items,roleKey=null)=>items.map(u=>{const role=roleKey||u.role||'team_member';return `<div class="user"><div>${esc(u.name)}<small class="tag">${esc(u.tag)}${u.role_label?' · '+esc(u.role_label):''}</small></div><button class="danger" onclick="removeCard('${encodeURIComponent(u.tag)}','${role}','${encodeURIComponent(u.name)}')">Remove</button></div>`}).join('')||'<p class="muted">None assigned.</p>';document.getElementById('teamList').innerHTML=render(d.global_list);document.getElementById('leadList').innerHTML=render(d.sub_team_leads,'sub_team_lead');document.getElementById('mentorList').innerHTML=render(d.mentors,'mentor')}catch(e){msg(e.message)}}
// Ask the server to make a live Google Sheets connection test.
async function testConnection(){const btn=document.getElementById('testSheetsButton');btn.disabled=true;btn.textContent='Testing…';try{const d=await api('/admin/test-connection',{});msg(d.message);refresh()}catch(e){msg(e.message);refresh()}finally{btn.disabled=false;btn.textContent='Test Connection'}}
// Toggle test mode; in test mode, attendance is kept out of Sheets and CSV backups.
async function toggleTesting(){try{const d=await api('/admin/testing',{enabled:document.getElementById('testingButton').textContent.includes('Turn testing mode ON')});msg(d.message);refresh()}catch(e){msg(e.message)}}
// Tell Flask to treat the next physical RFID scan as a card assignment.
async function prepareScan(){try{capturedTag=null;await api('/admin/prepare-scan',{kind:'card'});scanner.focus();document.getElementById('scanStatus').textContent='Waiting for a card scan… Tap the card on the reader.';if(statusTimer)clearInterval(statusTimer);statusTimer=setInterval(checkScan,400)}catch(e){msg(e.message)}}
// Check whether the server has received the pending RFID scan.
async function checkScan(){try{const d=await api('/admin/scan-result');if(d.tag){capturedTag=d.tag;clearInterval(statusTimer);document.getElementById('scanStatus').textContent='Captured card: '+d.tag;msg('Card captured. Save its role and name.')}}catch(e){clearInterval(statusTimer);msg(e.message)}}
// Validate the selected name/role and save the captured card assignment.
async function saveCard(){if(!capturedTag){msg('Scan a card first.');return}const role=document.getElementById('cardRole').value,name=document.getElementById('personName').value.trim();if(!name){msg('Enter a name for this person, including mentors.');return}capturedTag=String(capturedTag).replace(/\s+/g,'');if(!/^[0-9]+$/.test(capturedTag)){msg('Card number must contain only digits (whitespace ignored).');return}try{const d=await api('/admin/cards/add',{tag:capturedTag,role,name});msg(d.message);capturedTag=null;document.getElementById('personName').value='';refresh()}catch(e){msg(e.message)}}
// Confirm and remove an assignment. Attendance history is retained by the server.
async function removeCard(tag,role,name){tag=decodeURIComponent(tag);name=decodeURIComponent(name);if(!confirm('Remove '+name+' (card '+tag+') from '+role.replaceAll('_',' ')+'? This does not delete attendance history.'))return;try{const d=await api('/admin/cards/remove',{tag,role});msg(d.message);refresh()}catch(e){msg(e.message)}}refresh();
</script></body></html>"""

# Locked-state admin page shown to visitors without a valid admin session. It provides
# a keyboard fallback but does not grant access until the server validates the MASTER number.
LOCKED_ADMIN_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RFID Admin Panel // Access Locked</title>
<style>
:root{
  --bg:#090d0a;--panel:#111a14;--panel2:#0c140f;--border:#254a30;
  --green:#8cff9e;--green2:#38a653;--muted:#94aa99;--red:#ff7777;
  --text:#d8ffe0;--blue:#82dfff;
}
*{box-sizing:border-box}
html,body{min-height:100%;margin:0}
body{
  min-height:100vh;color:var(--text);font:15px Arial,sans-serif;
  background:radial-gradient(ellipse at top,#101b13 0%,var(--bg) 60%);
}
body:before{
  content:"";position:fixed;inset:0;pointer-events:none;opacity:.22;
  background:repeating-linear-gradient(0deg,rgba(140,255,158,.025) 0 1px,transparent 1px 4px);
}
header{
  min-height:80px;padding:12px 24px;display:flex;align-items:center;
  justify-content:space-between;gap:16px;flex-wrap:wrap;
  background:rgba(17,26,20,.94);border-bottom:1px solid var(--border);
  color:var(--green);letter-spacing:1.5px;font-size:18px;
}
.brand{display:flex;align-items:center;gap:13px}
.brand-mark{
  width:36px;height:36px;border:1px solid #327b45;border-radius:9px;
  display:grid;place-items:center;background:#102318;color:var(--green);
  font: bold 17px "Courier New",monospace;
}
.brand small{display:block;margin-top:4px;color:var(--muted);font-size:10px;letter-spacing:2px}
.header-actions{display:flex;gap:10px;flex-wrap:wrap}
a.action{
  color:var(--green);text-decoration:none;background:#174d27;
  border:1px solid #327b45;padding:10px 16px;border-radius:8px;
  letter-spacing:.5px;font-size:13px;transition:background .15s,border-color .15s;
}
a.action:hover{background:#216637;border-color:var(--green)}
main{
  width:min(1120px,calc(100% - 36px));min-height:calc(100vh - 145px);
  margin:26px auto 42px;display:flex;flex-direction:column;justify-content:center;
}
.eyebrow{color:#78917d;font:11px "Courier New",monospace;letter-spacing:2px;margin:0 0 12px}
.layout{
  display:grid;grid-template-columns:minmax(0,1.3fr) minmax(270px,.7fr);
  gap:18px;align-items:stretch;
}
.terminal,.side-card{
  background:rgba(17,26,20,.94);border:1px solid var(--border);
  border-radius:14px;box-shadow:0 12px 35px rgba(0,0,0,.25);
}
.terminal{padding:clamp(22px,4vw,38px);position:relative;overflow:hidden}
.terminal:before{
  content:"";position:absolute;left:0;top:0;bottom:0;width:3px;
  background:var(--green);opacity:.75;
}
.terminal-top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:28px}
.terminal-top span:first-child{color:var(--muted);font:11px "Courier New",monospace;letter-spacing:2px}
.pill{
  border:1px solid #8b4545;background:rgba(80,20,20,.22);color:#ff9b9b;
  border-radius:999px;padding:6px 11px;font:11px "Courier New",monospace;letter-spacing:1px;
}
.lock-icon{
  width:56px;height:56px;border-radius:13px;display:grid;place-items:center;
  color:#ffb2a0;background:rgba(129,43,37,.18);border:1px solid #713c35;
  font-size:25px;margin-bottom:20px;
}
h1{font-size:clamp(27px,4vw,40px);line-height:1.1;margin:0 0 12px;color:#e7ffeb;letter-spacing:.2px}
.lead{max-width:580px;color:var(--muted);line-height:1.65;margin:0 0 28px}
.status-list{
  border:1px solid #26382b;border-radius:10px;background:rgba(5,10,7,.5);
  padding:16px 18px;font:13px/2 "Courier New",monospace;
}
.status-row{display:flex;gap:12px;flex-wrap:wrap}
.status-key{width:78px;color:#78917d}
.status-value{color:#a8c8ae}
.status-value.alert{color:#ff9999}
.status-value.good{color:var(--green)}
.cursor{display:inline-block;width:8px;height:15px;background:var(--green);vertical-align:middle;margin-left:5px;animation:blink 1s step-end infinite}
@keyframes blink{50%{opacity:0}}
.side-card{padding:22px;display:flex;flex-direction:column;justify-content:space-between}
.side-card h2{color:var(--green);font-size:17px;margin:0 0 12px}
.side-card p{color:var(--muted);font-size:13px;line-height:1.65;margin:0 0 18px}
.steps{list-style:none;padding:0;margin:0}
.steps li{display:flex;gap:11px;padding:12px 0;border-top:1px solid #26382b;color:#c4d9c9;font-size:13px;line-height:1.5}
.step-num{
  flex:0 0 23px;height:23px;border:1px solid #327b45;border-radius:6px;
  display:grid;place-items:center;color:var(--green);font:12px "Courier New",monospace;
}
kbd{
  display:inline-block;padding:3px 6px;border:1px solid #396b45;border-radius:5px;
  background:#080e0a;color:var(--green);font:11px "Courier New",monospace;
}
.side-footer{border-top:1px solid #26382b;padding-top:15px;margin-top:18px;color:#78917d;font:11px/1.7 "Courier New",monospace}
.watermark{position:fixed;right:18px;bottom:12px;color:#78917d;font-size:11px;letter-spacing:.35px;opacity:.72;pointer-events:none;text-shadow:0 1px 3px #000}
#auth{
  display:none;position:fixed;inset:0;background:rgba(0,0,0,.82);
  z-index:5;align-items:center;justify-content:center;padding:20px;backdrop-filter:blur(5px)
}
.panel{
  width:min(520px,100%);border:1px solid var(--green2);border-radius:14px;
  background:#071009;box-shadow:0 0 35px rgba(0,59,19,.55),0 18px 55px #000;
  padding:26px;color:var(--text)
}
.panel .eyebrow{color:#78917d}
.panel h2{font-size:22px;font-weight:600;color:var(--green);margin:0 0 8px}
.panel p{color:var(--muted);font-size:13px;line-height:1.6}
input{
  width:100%;margin:12px 0 16px;background:#020402;border:1px solid #396b45;
  border-radius:8px;color:var(--green);padding:14px;font:16px "Courier New",monospace;outline:none
}
input:focus{border-color:var(--green);box-shadow:0 0 0 3px rgba(140,255,158,.1)}
.buttons{display:flex;gap:9px;flex-wrap:wrap}
button{
  background:#174d27;color:var(--green);border:1px solid #327b45;border-radius:8px;
  padding:11px 16px;font:13px Arial,sans-serif;font-weight:700;letter-spacing:.4px;cursor:pointer
}
button:hover{background:#216637}
button.secondary{background:#090d09;color:var(--muted);border-color:#31513a}
button.secondary:hover{background:#17251a}
#message{min-height:20px;margin-top:14px;color:var(--red);font-size:12px}
@media(max-width:760px){
  header{padding:12px 16px;font-size:14px}
  main{width:calc(100% - 22px);margin:16px auto 36px;min-height:auto}
  .layout{grid-template-columns:1fr}
  .side-card{gap:18px}
  .watermark{font-size:10px;right:10px;bottom:7px}
}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="brand-mark">RF</div>
    <div>RFID TIME TRACKING SYSTEM<small>SECURE ADMINISTRATION PORTAL</small></div>
  </div>
  <nav class="header-actions"><a class="action" href="/">← RETURN TO TERMINAL</a></nav>
</header>
<main>
  <p class="eyebrow">SYSTEM / ADMINISTRATION / AUTHENTICATION</p>
  <div class="layout">
    <section class="terminal">
      <div class="terminal-top"><span>SECURE SHELL // ACCESS CONTROL</span><span class="pill">● LOCKED</span></div>
      <div class="lock-icon">⌑</div>
      <h1>Admin access required</h1>
      <p class="lead">This area is restricted to authorized administrators. Present an approved RFID credential at the terminal to continue, or use the keyboard authentication option.</p>
      <div class="status-list" aria-label="Authentication status">
        <div class="status-row"><span class="status-key">[ SYSTEM ]</span><span class="status-value good">ADMIN GATE INITIALIZED</span></div>
        <div class="status-row"><span class="status-key">[ AUTH ]</span><span class="status-value">ACCESS TOKEN NOT PRESENT</span></div>
        <div class="status-row"><span class="status-key">[ CHECK ]</span><span class="status-value">MASTER OR REGISTERED MENTOR REQUIRED</span></div>
        <div class="status-row"><span class="status-key">[ STATE ]</span><span class="status-value alert">ACCESS LOCKED</span></div>
        <div class="status-row"><span class="status-key">[ WAIT ]</span><span class="status-value">AWAITING CREDENTIAL INPUT<span class="cursor"></span></span></div>
      </div>
    </section>
    <aside class="side-card">
      <div>
        <h2>Authentication methods</h2>
        <p>Choose either approved method to request access to the administration dashboard.</p>
        <ul class="steps">
          <li><span class="step-num">01</span><span><strong>RFID card</strong><br>Scan the MASTER card or a registered mentor card at the terminal.</span></li>
          <li><span class="step-num">02</span><span><strong>Keyboard fallback</strong><br>Press <kbd>CTRL</kbd> + <kbd>ALT</kbd> + <kbd>M</kbd>, then enter the MASTER card number.</span></li>
        </ul>
      </div>
      <div class="side-footer">LOCAL RFID CONTROLLER<br>UNAUTHORIZED ACCESS IS NOT PERMITTED</div>
    </aside>
  </div>
</main>
<div class="watermark">Developed and Maintained by Oliver Hunt</div>
<div id="auth">
  <div class="panel">
    <div class="eyebrow">SECURE ADMIN AUTHENTICATION</div>
    <h2>MASTER OVERRIDE</h2>
    <p>Enter the MASTER card number to request admin access.</p>
    <form id="form">
      <input id="master" inputmode="numeric" autocomplete="off" placeholder="MASTER CARD NUMBER">
      <div class="buttons">
        <button type="submit">AUTHENTICATE</button>
        <button type="button" class="secondary" id="cancel">CANCEL [ESC]</button>
      </div>
    </form>
    <div id="message" role="status" aria-live="polite"></div>
  </div>
</div>
<script>
// The browser only collects the credential; Flask performs the actual validation.
const auth=document.getElementById('auth'),master=document.getElementById('master'),message=document.getElementById('message');
function openAuth(){auth.style.display='flex';master.value='';message.textContent='';master.focus()}
function closeAuth(){auth.style.display='none'}
document.addEventListener('keydown',e=>{
  if(e.ctrlKey&&e.altKey&&e.key.toLowerCase()==='m'){e.preventDefault();openAuth()}
  else if(e.key==='Escape'&&auth.style.display==='flex'){closeAuth()}
});
document.getElementById('cancel').onclick=closeAuth;
document.getElementById('form').addEventListener('submit',async e=>{
  e.preventDefault();
  try{
    const r=await fetch('/admin/key-auth',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({master_number:master.value.trim()})});
    const d=await r.json();
    if(!r.ok)throw new Error(d.error||'ACCESS DENIED');
    location.href='/admin';
  }catch(err){message.textContent='[ DENIED ] '+err.message;master.select()}
});
</script>
</body>
</html>"""


# Verify keyboard-entered MASTER credentials. Attempts are rate-limited per remote IP,
# then a successful check creates the Flask session used by protected admin routes.
@app.route("/admin/key-auth", methods=["POST"])
def admin_key_auth():
    payload = request.get_json(silent=True) or {}
    supplied = str(payload.get("master_number", "")).strip()
    remote = request.remote_addr or "unknown"
    now = time.time()
    # Keep only failed attempts from the last minute before applying the rate limit.
    recent = [stamp for stamp in admin_key_attempts.get(remote, []) if now - stamp < 60]
    if len(recent) >= 5:
        admin_key_attempts[remote] = recent
        return jsonify({"error": "Too many attempts. Wait 60 seconds or scan an authorized card."}), 429
    if not secrets.compare_digest(supplied, MASTER_TAG):
        recent.append(now)
        admin_key_attempts[remote] = recent
        return jsonify({"error": "Incorrect MASTER number."}), 403
    admin_key_attempts.pop(remote, None)
    session.clear()
    session["admin_ok"] = True
    session["admin_auth_method"] = "master_keyboard"
    add_log("ADMIN — MASTER number accepted through keyboard authentication.", sound="master")
    return jsonify({"ok": True, "message": "Admin access granted."})


# Decorator for admin API routes. It rejects requests unless the browser session
# contains the admin_ok flag established by an authorized login path.
def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_ok"):
            return jsonify(
                {"error": "Scan the MASTER card or an assigned mentor card at the terminal to access admin."}), 401
        return fn(*args, **kwargs)

    return wrapper


# Clear all session data and return the browser to the public terminal page.
@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("terminal"))


# Serve the admin dashboard only while an authenticated session or recent mentor/Master
# card authorization is valid; otherwise show the locked access screen.
@app.route("/admin")
def admin_page():
    global mentor_admin_until
    # A recent physical mentor/MASTER scan can establish the web session without a form login.
    if not session.get("admin_ok") and time.time() <= mentor_admin_until:
        session["admin_ok"] = True
    if not session.get("admin_ok"):
        return render_template_string(LOCKED_ADMIN_HTML), 403
    return render_template_string(ADMIN_HTML)


# Return the dashboard data as JSON. The global list includes team members, leads,
# and mentors, with role labels so the browser can render them together.
@app.route("/admin/state")
@admin_required
def admin_state():
    # Build separate role lists from the same source mappings, then combine them for
    # the Global List panel so mentors and sub-team leads are visible there as well.
    users = [{"tag": tag, "name": name} for tag, name in sorted(USER_TAGS.items(), key=lambda x: x[1].lower())]
    team_members = [u for u in users if u["tag"] not in SUB_TEAM_LEAD_TAGS]
    sub_team_leads = [{**u, "role": "sub_team_lead", "role_label": "Sub-Team Lead"} for u in users if
                      u["tag"] in SUB_TEAM_LEAD_TAGS]
    mentors = [
        {"tag": tag, "name": MENTOR_NAMES.get(tag, "Mentor (name not set)"), "role": "mentor", "role_label": "Mentor"}
        for tag in sorted(MENTOR_TAGS, key=lambda t: MENTOR_NAMES.get(t, "").casefold())]
    global_list = ([{**u, "role": "team_member", "role_label": "Team Member"} for u in team_members]
                   + sub_team_leads + mentors)
    global_list.sort(key=lambda u: u["name"].casefold())
    return jsonify({"testing_mode": TESTING_MODE,
                    "sheets_connected": USE_SHEETS and not TESTING_MODE,
                    "global_list": global_list,
                    "team_members": team_members,
                    "sub_team_leads": [dict(u) for u in sub_team_leads],
                    "mentors": mentors})


# Admin-only endpoint for explicitly testing Google Sheets credentials/connectivity.
@app.route("/admin/test-connection", methods=["POST"])
@admin_required
def admin_test_connection():
    global sheets_error_logged
    sheets_error_logged = False  # Reset so we definitely log the result of this manual test
    connect_to_sheets(force=True)
    if USE_SHEETS:
        return jsonify({"ok": True, "message": "Google Sheets connected successfully."})
    else:
        return jsonify({"error": "Google Sheets connection failed. Check your credentials and internet."}), 500


# Enable/disable test mode. Turning it on also discards pending sheet writes so
# activity generated during a test cannot be exported later by accident.
@app.route("/admin/testing", methods=["POST"])
@admin_required
def admin_testing():
    global TESTING_MODE
    enabled = bool((request.get_json(silent=True) or {}).get("enabled"))
    TESTING_MODE = enabled
    if enabled:
        # Drop writes that have not yet reached Google Sheets; this prevents test activity
        # queued just before the switch from exporting after test mode is turned on.
        while True:
            try:
                sheets_queue.get_nowait()
                sheets_queue.task_done()
            except queue.Empty:
                break
    try:
        save_admin_config()
    except Exception as exc:
        return jsonify({"error": f"Could not save admin settings: {exc}"}), 500
    add_log("ADMIN — Testing mode " + (
        "ENABLED; exports and activity backups disabled." if enabled else "DISABLED; normal saving restored."),
            sound="master")
    return jsonify({"ok": True, "message": "Testing mode " + ("enabled." if enabled else "disabled.")})


# Arm the next terminal RFID scan for the admin assignment workflow. The lock protects
# shared scan state because scans arrive from a separate worker thread.
@app.route("/admin/prepare-scan", methods=["POST"])
@admin_required
def admin_prepare_scan():
    global pending_admin_scan
    kind = (request.get_json(silent=True) or {}).get("kind")
    if kind not in ("card", "user", "mentor"):
        return jsonify({"error": "Invalid scan type."}), 400
    with admin_state_lock:
        pending_admin_scan = {"kind": kind, "tag": None, "captured_at": None}
    return jsonify({"ok": True})


# Return a captured pending card number once, then clear it so it cannot be reused.
@app.route("/admin/scan-result")
@admin_required
def admin_scan_result():
    global pending_admin_scan
    with admin_state_lock:
        if pending_admin_scan and pending_admin_scan.get("tag"):
            tag = pending_admin_scan["tag"]
            pending_admin_scan = None
            return jsonify({"tag": tag})
    return jsonify({"tag": None})


# Create a card assignment for a team member, sub-team lead, or mentor. Validate
# card syntax, reserved IDs, duplicate cards/names, and persist before confirming success.
@app.route("/admin/cards/add", methods=["POST"])
@admin_required
def admin_add_card():
    global USER_TAGS, MENTOR_TAGS, SUB_TEAM_LEAD_TAGS
    data = request.get_json(silent=True) or {}
    raw_tag = data.get("tag", "")
    try:
        tag = normalize_card_number(raw_tag)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    name = str(data.get("name", "")).strip()
    role = str(data.get("role", ""))
    if role not in ("team_member", "sub_team_lead", "mentor"):
        return jsonify({"error": "Choose a valid role."}), 400
    if not name or len(name) > 80:
        return jsonify({"error": "Enter a name between 1 and 80 characters for every role."}), 400
    if tag == MASTER_TAG:
        return jsonify({"error": "The MASTER card is reserved and cannot be reassigned."}), 409
    # Card IDs and person names must be unique across all current role assignments.
    if tag in USER_TAGS or tag in MENTOR_TAGS:
        return jsonify({"error": "That card is already assigned. Remove its current assignment first."}), 409
    all_assigned_names = list(USER_TAGS.values()) + list(MENTOR_NAMES.values())
    if any(existing.casefold() == name.casefold() for existing in all_assigned_names):
        return jsonify({"error": "That name is already assigned to another card."}), 409
    if role == "mentor":
        MENTOR_TAGS.add(tag)
        MENTOR_NAMES[tag] = name
    else:
        USER_TAGS[tag] = name
        if role == "sub_team_lead":
            SUB_TEAM_LEAD_TAGS.add(tag)
    try:
        save_admin_config()
    except Exception as exc:
        USER_TAGS.pop(tag, None);
        MENTOR_TAGS.discard(tag);
        MENTOR_NAMES.pop(tag, None);
        SUB_TEAM_LEAD_TAGS.discard(tag)
        return jsonify({"error": f"Could not save card assignment: {exc}"}), 500
    add_log(f"ADMIN — Assigned {role.replace('_', ' ')} card" + (f" to {name}." if name else "."))
    return jsonify({"ok": True, "message": f"Assigned card as {role.replace('_', ' ')}."})


# Remove a role assignment. If a team member with an active timer is removed, close
# that session first so the system does not leave an orphaned active timer.
@app.route("/admin/cards/remove", methods=["POST"])
@admin_required
def admin_remove_card():
    data = request.get_json(silent=True) or {}
    tag, role = str(data.get("tag", "")).strip(), str(data.get("role", ""))
    if role == "mentor" and tag in MENTOR_TAGS:
        MENTOR_TAGS.remove(tag)
        MENTOR_NAMES.pop(tag, None)
    elif role in ("team_member", "sub_team_lead") and tag in USER_TAGS:
        name = USER_TAGS.pop(tag)
        SUB_TEAM_LEAD_TAGS.discard(tag)
        if name in active_timers:
            clock_out(name)
    else:
        return jsonify({"error": "Card assignment not found."}), 404
    try:
        save_admin_config()
    except Exception as exc:
        return jsonify({"error": f"Could not save card removal: {exc}"}), 500
    add_log(f"ADMIN — Removed {role.replace('_', ' ')} card assignment.")
    return jsonify({"ok": True, "message": "Card assignment removed."})


# Legacy team-member-only add endpoint retained for compatibility with older clients.
@app.route("/admin/users/add", methods=["POST"])
@admin_required
def admin_add_user():
    data = request.get_json(silent=True) or {}
    tag, name = str(data.get("tag", "")).strip(), str(data.get("name", "")).strip()
    if not tag or not name or len(name) > 80:
        return jsonify({"error": "A card ID and a name (1–80 characters) are required."}), 400
    if tag == MASTER_TAG or tag in MENTOR_TAGS:
        return jsonify({"error": "That card is reserved for a system or mentor function."}), 400
    if tag in USER_TAGS:
        return jsonify({"error": "That card is already assigned. Remove its existing assignment first."}), 409
    if any(existing_name.casefold() == name.casefold() for existing_name in USER_TAGS.values()):
        return jsonify({"error": "That name is already assigned to another card."}), 409
    USER_TAGS[tag] = name
    try:
        save_admin_config()
    except Exception as exc:
        USER_TAGS.pop(tag, None)
        return jsonify({"error": f"Could not save assignment: {exc}"}), 500
    add_log(f"ADMIN — Assigned RFID card to {name}.")
    return jsonify({"ok": True, "message": f"Assigned {name} to card {tag}."})


# Legacy team-member-only removal endpoint; active attendance is closed before deletion.
@app.route("/admin/users/remove", methods=["POST"])
@admin_required
def admin_remove_user():
    data = request.get_json(silent=True) or {}
    tag = str(data.get("tag", "")).strip()
    name = USER_TAGS.get(tag)
    if not name:
        return jsonify({"error": "User assignment not found."}), 404
    if name in active_timers:
        clock_out(name)
    USER_TAGS.pop(tag, None)
    try:
        save_admin_config()
    except Exception as exc:
        USER_TAGS[tag] = name
        return jsonify({"error": f"Could not save removal: {exc}"}), 500
    add_log(f"ADMIN — Removed user {name} and their RFID assignment.")
    return jsonify({"ok": True, "message": f"Removed {name} and their card assignment."})


# Legacy mentor-only add endpoint retained for older admin clients.
@app.route("/admin/mentors/add", methods=["POST"])
@admin_required
def admin_add_mentor():
    data = request.get_json(silent=True) or {}
    tag = str(data.get("tag", "")).strip()
    if not tag:
        return jsonify({"error": "A card ID is required."}), 400
    if tag == MASTER_TAG or tag in USER_TAGS:
        return jsonify({"error": "That card is already reserved or assigned to a user."}), 409
    MENTOR_TAGS.add(tag)
    try:
        save_admin_config()
    except Exception as exc:
        MENTOR_TAGS.discard(tag)
        return jsonify({"error": f"Could not save mentor card: {exc}"}), 500
    add_log("ADMIN — Mentor card assigned.")
    return jsonify({"ok": True, "message": f"Mentor card {tag} assigned."})


# Legacy mentor-only removal endpoint retained for older admin clients.
@app.route("/admin/mentors/remove", methods=["POST"])
@admin_required
def admin_remove_mentor():
    tag = str((request.get_json(silent=True) or {}).get("tag", "")).strip()
    if tag not in MENTOR_TAGS:
        return jsonify({"error": "Mentor card not found."}), 404
    MENTOR_TAGS.remove(tag)
    try:
        save_admin_config()
    except Exception as exc:
        MENTOR_TAGS.add(tag)
        return jsonify({"error": f"Could not save mentor-card removal: {exc}"}), 500
    add_log("ADMIN — Mentor card removed.")
    return jsonify({"ok": True, "message": "Mentor card removed."})


# Public terminal scan endpoint. It validates that a value was supplied, then starts
# process_tag in a daemon thread so the HTTP response is not held up by scan processing.
@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    tag = str(data.get("tag", "")).strip()
    if not tag:
        return jsonify({"error": "Missing card ID."}), 400
    # Run the decision tree away from the request thread to keep the terminal responsive.
    threading.Thread(target=process_tag, args=(tag,), daemon=True).start()
    return jsonify({"ok": True})


# Browser polling endpoint: provide recent terminal lines, queued sounds, and connection state.
@app.route("/log")
def log():
    sounds = list(sound_queue)
    sound_queue.clear()
    return jsonify({
        "lines": terminal_log,
        "sounds": sounds,
        "online": USE_SHEETS and not TESTING_MODE,
        "testing_mode": TESTING_MODE
    })


# Start Flask on all network interfaces so other devices on the local network can open it.
def run_web():
    logging.getLogger('werkzeug').setLevel(logging.ERROR)
    app.run(host="0.0.0.0", port=5000, debug=False)


# Launch background workers and the web server. The main thread then stays alive until
# Ctrl+C is pressed; daemon threads stop when the process exits.
# =============================================================================
# START
# =============================================================================

add_log("SYSTEM — Started, waiting for card scans")

threading.Thread(target=sheets_worker, daemon=True).start()
threading.Thread(target=run_web, daemon=True).start()
threading.Thread(target=midnight_watcher, daemon=True).start()
threading.Thread(target=sync_worker_loop, daemon=True).start()
if not TESTING_MODE:
    threading.Thread(target=connect_to_sheets, daemon=True).start()
else:
    USE_SHEETS = False
    print("🧪 Testing mode active — Google Sheets connection and exports are disabled.")

print("📡 Web terminal running at http://localhost:5000")
print("   Admin panel: http://localhost:5000/admin (scan MASTER/mentor, or press Ctrl+Alt+M and enter MASTER number)")
print("   Open browser and scan cards through the page.")
print("   Press CTRL+C to exit.")

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("\n👋 Exiting RFID system...")
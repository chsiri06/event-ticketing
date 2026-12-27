import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import time
import uuid
import webbrowser
from contextlib import contextmanager
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:
    import qrcode
except ImportError:
    qrcode = None

FOLDER = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(FOLDER, "tickets_v2.db")
PAGE_FILE = os.path.join(FOLDER, "ticket_v2.html")
LOCK_SECONDS = int(os.environ.get("LOCK_SECONDS", 10 * 60))
LOGIN_SECONDS = 12 * 60 * 60


class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


@contextmanager
def database():
    con = sqlite3.connect(DB_FILE, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


TABLES = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS organisers (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    salt          TEXT NOT NULL,
    password_hash TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS logins (
    token_hash   TEXT PRIMARY KEY,
    organiser_id INTEGER NOT NULL REFERENCES organisers(id),
    expires      INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS venues (
    id           INTEGER PRIMARY KEY,
    organiser_id INTEGER NOT NULL REFERENCES organisers(id),
    venue TEXT NOT NULL, address TEXT NOT NULL, map_link TEXT NOT NULL,
    row_count INTEGER NOT NULL, per_row INTEGER NOT NULL,
    aisle_after INTEGER NOT NULL, blocked TEXT NOT NULL,
    UNIQUE (organiser_id, venue));

CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY,
    organiser_id INTEGER NOT NULL REFERENCES organisers(id),
    name TEXT NOT NULL, venue TEXT NOT NULL, address TEXT NOT NULL,
    map_link TEXT NOT NULL, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL,
    aisle_after INTEGER NOT NULL,
    cancel_hours INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS seats (
    id         INTEGER PRIMARY KEY,
    event_id   INTEGER NOT NULL REFERENCES events(id),
    row_name   TEXT NOT NULL, number INTEGER NOT NULL,
    kind       TEXT NOT NULL, price INTEGER NOT NULL,
    blocked    INTEGER NOT NULL DEFAULT 0,
    held_by    TEXT,
    held_until INTEGER NOT NULL DEFAULT 0,
    ticket_id  TEXT,
    UNIQUE (event_id, row_name, number));

CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY,
    event_id INTEGER NOT NULL REFERENCES events(id),
    seat TEXT NOT NULL, kind TEXT NOT NULL, price INTEGER NOT NULL,
    name TEXT NOT NULL, email TEXT NOT NULL,
    booked_at TEXT NOT NULL, used_at TEXT, cancelled_at TEXT);

CREATE UNIQUE INDEX IF NOT EXISTS one_ticket ON tickets (event_id, email)
    WHERE cancelled_at IS NULL;
"""


def create_tables():
    with database() as con:
        con.executescript(TABLES)
        con.execute("INSERT OR IGNORE INTO settings VALUES ('secret', ?)",
                    (secrets.token_hex(32),))


def now_text():
    return datetime.now().strftime("%Y-%m-%dT%H:%M")


def text(data, key, label, longest=200, required=True):
    value = str(data.get(key) or "").strip()
    if required and not value:
        raise Problem("Enter the " + label)
    if len(value) > longest:
        raise Problem("The %s is too long" % label)
    return value


def number(data, key, label, low, high):
    try:
        value = int(data.get(key))
    except (TypeError, ValueError):
        raise Problem("Enter a number for " + label)
    if not low <= value <= high:
        raise Problem("%s must be from %d to %d" % (label.capitalize(), low, high))
    return value


def email_address(data):
    value = text(data, "email", "email").lower()
    if "@" not in value or " " in value:
        raise Problem("Enter a valid email")
    return value


def date_time(data, key, label):
    try:
        return datetime.strptime(str(data.get(key)), "%Y-%m-%dT%H:%M")
    except ValueError:
        raise Problem("Choose the " + label)


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 600000).hex()


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def start_login(con, organiser_id):
    token = secrets.token_urlsafe(32)
    con.execute("DELETE FROM logins WHERE expires < ?", (int(time.time()),))
    con.execute("INSERT INTO logins VALUES (?, ?, ?)",
                (hash_token(token), organiser_id, int(time.time()) + LOGIN_SECONDS))
    return token


def register(data, organiser):
    name = text(data, "name", "name")
    email = email_address(data)
    password = str(data.get("password") or "")
    if not 8 <= len(password) <= 200:
        raise Problem("Use a password with at least 8 characters")
    salt = secrets.token_hex(16)
    try:
        with database() as con:
            cur = con.execute(
                "INSERT INTO organisers (name, email, salt, password_hash) "
                "VALUES (?, ?, ?, ?)", (name, email, salt, hash_password(password, salt)))
            token = start_login(con, cur.lastrowid)
    except sqlite3.IntegrityError:
        raise Problem("This email is already registered. Log in instead")
    return {"message": "Account created", "set_login": token}


def login(data, organiser):
    email = email_address(data)
    password = str(data.get("password") or "")[:200]
    with database() as con:
        found = con.execute("SELECT * FROM organisers WHERE email = ?", (email,)).fetchone()
        typed = hash_password(password, found["salt"] if found else "00" * 16)
        if not found or not hmac.compare_digest(typed, found["password_hash"]):
            raise Problem("Wrong email or password")
        token = start_login(con, found["id"])
    return {"message": "Logged in", "set_login": token}


def logout(data, organiser):
    with database() as con:
        con.execute("DELETE FROM logins WHERE organiser_id = ?", (organiser["id"],))
    return {"message": "Logged out", "set_login": ""}


def find_organiser(token):
    if not token:
        return None
    with database() as con:
        row = con.execute(
            "SELECT o.id, o.name FROM logins l JOIN organisers o ON o.id = l.organiser_id "
            "WHERE l.token_hash = ? AND l.expires > ?",
            (hash_token(token), int(time.time()))).fetchone()
        return dict(row) if row else None


def add_event(data, organiser):
    name = text(data, "name", "event name")
    venue = text(data, "venue", "venue")
    address = text(data, "address", "address", required=False)
    map_link = text(data, "map_link", "map link", 500, required=False)
    if map_link and not map_link.startswith("https://"):
        raise Problem("The map link must start with https://")
    starts = date_time(data, "starts_at", "start time")
    ends = date_time(data, "ends_at", "end time")
    if starts <= datetime.now():
        raise Problem("The start time must be in the future")
    if ends <= starts:
        raise Problem("The end time must be after the start time")

    row_count = number(data, "row_count", "rows", 1, 26)
    per_row = number(data, "per_row", "seats in each row", 1, 30)
    aisle_after = number(data, "aisle_after", "aisle", 0, 30)
    vip_rows = number(data, "vip_rows", "VIP rows", 0, row_count)
    vip_price = number(data, "vip_price", "VIP price", 0, 100000)
    price = number(data, "price", "general price", 0, 100000)
    cancel_hours = number(data, "cancel_hours", "cancellation hours", 0, 720)
    blocked = text(data, "blocked", "unusable seats", 500, required=False).upper()
    blocked_seats = set(blocked.replace(",", " ").split())

    seats = []
    for r in range(row_count):
        row_name = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[r]
        vip = r < vip_rows
        for n in range(1, per_row + 1):
            seats.append((row_name, n, "VIP" if vip else "General",
                          vip_price if vip else price,
                          int(row_name + str(n) in blocked_seats)))
    unknown = blocked_seats - {s[0] + str(s[1]) for s in seats}
    if unknown:
        raise Problem("These seats are not in the layout: " + ", ".join(sorted(unknown)))
    if all(seat[4] for seat in seats):
        raise Problem("At least one seat must be usable")

    with database() as con:
        cur = con.execute(
            "INSERT INTO events (organiser_id, name, venue, address, map_link, starts_at, "
            "ends_at, aisle_after, cancel_hours) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (organiser["id"], name, venue, address, map_link, data["starts_at"],
             data["ends_at"], aisle_after, cancel_hours))
        con.executemany(
            "INSERT INTO seats (event_id, row_name, number, kind, price, blocked) "
            "VALUES (%d, ?, ?, ?, ?, ?)" % cur.lastrowid, seats)
        con.execute(
            "INSERT OR REPLACE INTO venues (organiser_id, venue, address, map_link, "
            "row_count, per_row, aisle_after, blocked) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (organiser["id"], venue, address, map_link, row_count, per_row,
             aisle_after, blocked))
    return {"message": "Event published", "id": cur.lastrowid}


def list_events(query, organiser):
    with database() as con:
        rows = con.execute(
            "SELECT e.id, e.name, e.venue, e.starts_at, e.ends_at, "
            "  MIN(s.price) AS lowest_price, "
            "  SUM(s.ticket_id IS NULL AND s.held_until <= ?) AS seats_left "
            "FROM events e JOIN seats s ON s.event_id = e.id AND s.blocked = 0 "
            "WHERE e.starts_at > ? GROUP BY e.id ORDER BY e.starts_at",
            (int(time.time()), now_text()))
        return [dict(row) for row in rows]


def one_event(query, organiser):
    with database() as con:
        event = con.execute(
            "SELECT id, name, venue, address, map_link, starts_at, ends_at, aisle_after, "
            "cancel_hours FROM events WHERE id = ?", (query.get("id"),)).fetchone()
        if not event:
            raise Problem("This event was not found", 404)
        seats = []
        for s in con.execute("SELECT * FROM seats WHERE event_id = ? "
                             "ORDER BY row_name, number", (event["id"],)):
            state = ("blocked" if s["blocked"] else "booked" if s["ticket_id"]
                     else "locked" if s["held_until"] > time.time() else "free")
            seats.append({"id": s["id"], "row": s["row_name"], "number": s["number"],
                          "kind": s["kind"], "price": s["price"], "state": state})
    return {**dict(event), "seats": seats, "open": event["starts_at"] > now_text()}


def lock_seat(data, organiser):
    lock = secrets.token_urlsafe(16)
    now = int(time.time())
    with database() as con:
        cur = con.execute(
            "UPDATE seats SET held_by = ?, held_until = ? "
            "WHERE id = ? AND blocked = 0 AND ticket_id IS NULL AND held_until <= ? "
            "AND event_id IN (SELECT id FROM events WHERE starts_at > ?)",
            (lock, now + LOCK_SECONDS, str(data.get("seat_id")), now, now_text()))
        if cur.rowcount == 0:
            raise Problem("Someone else has this seat. Choose another one", 409)
        con.execute("UPDATE seats SET held_by = NULL, held_until = 0 "
                    "WHERE held_by = ? AND ticket_id IS NULL", (str(data.get("old_lock")),))
    return {"message": "Seat locked for you", "lock": lock, "seconds": LOCK_SECONDS}


def unlock_seat(data, organiser):
    with database() as con:
        con.execute("UPDATE seats SET held_by = NULL, held_until = 0 "
                    "WHERE held_by = ? AND ticket_id IS NULL", (str(data.get("lock")),))
    return {"message": "Seat released"}


def pay(data, organiser):
    name = text(data, "name", "name")
    email = email_address(data)
    ticket_id = str(uuid.uuid4())
    lock = str(data.get("lock"))
    try:
        with database() as con:
            cur = con.execute(
                "UPDATE seats SET ticket_id = ?, held_until = 0 "
                "WHERE held_by = ? AND held_until > ? AND ticket_id IS NULL",
                (ticket_id, lock, int(time.time())))
            if cur.rowcount == 0:
                raise Problem("Your time ran out. Choose a seat again", 409)
            seat = con.execute("SELECT * FROM seats WHERE ticket_id = ?",
                               (ticket_id,)).fetchone()
            con.execute(
                "INSERT INTO tickets (id, event_id, seat, kind, price, name, email, booked_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ticket_id, seat["event_id"], seat["row_name"] + str(seat["number"]),
                 seat["kind"], seat["price"], name, email, now_text()))
    except sqlite3.IntegrityError:
        raise Problem("This email already has a ticket for this event")
    return {"message": "Booked", "code": ticket_id + "." + sign(ticket_id)}


def sign(ticket_id):
    with database() as con:
        secret = con.execute("SELECT value FROM settings WHERE name = 'secret'").fetchone()[0]
    return hmac.new(secret.encode(), ticket_id.encode(), hashlib.sha256).hexdigest()


def read_code(data):
    ticket_id, _, signature = str(data.get("code") or "").strip().partition(".")
    if not hmac.compare_digest(signature.encode(), sign(ticket_id).encode()):
        raise Problem("Fake or damaged ticket")
    return ticket_id


def show_ticket(data, organiser):
    with database() as con:
        ticket = con.execute(
            "SELECT t.seat, t.kind, t.price, t.name, t.email, t.used_at, t.cancelled_at, "
            "e.name AS event, e.venue, e.address, e.map_link, e.starts_at, e.cancel_hours "
            "FROM tickets t JOIN events e ON e.id = t.event_id WHERE t.id = ?",
            (read_code(data),)).fetchone()
    if not ticket:
        raise Problem("Ticket not found")
    last = (datetime.strptime(ticket["starts_at"], "%Y-%m-%dT%H:%M")
            - timedelta(hours=ticket["cancel_hours"]))
    can_cancel = (not ticket["used_at"] and not ticket["cancelled_at"]
                  and datetime.now() < last)
    return {**dict(ticket), "cancel_before": last.strftime("%Y-%m-%dT%H:%M"),
            "can_cancel": can_cancel}


def qr_picture(data, organiser):
    ticket_id = read_code(data)
    if qrcode is None:
        raise Problem('To see a QR code, run: python -m pip install "qrcode[pil]"')
    picture = io.BytesIO()
    qrcode.make(ticket_id + "." + sign(ticket_id)).save(picture, format="PNG")
    return {"picture": "data:image/png;base64," + base64.b64encode(picture.getvalue()).decode()}


def cancel_ticket(data, organiser):
    ticket_id = read_code(data)
    if not show_ticket(data, None)["can_cancel"]:
        raise Problem("This ticket can't be cancelled any more")
    with database() as con:
        cur = con.execute(
            "UPDATE tickets SET cancelled_at = ? "
            "WHERE id = ? AND used_at IS NULL AND cancelled_at IS NULL",
            (now_text(), ticket_id))
        if cur.rowcount == 0:
            raise Problem("This ticket can't be cancelled any more")
        con.execute("UPDATE seats SET ticket_id = NULL, held_by = NULL, held_until = 0 "
                    "WHERE ticket_id = ?", (ticket_id,))
    return {"message": "Ticket cancelled"}


def dashboard(query, organiser):
    with database() as con:
        events = con.execute(
            "SELECT e.id, e.name, e.venue, e.starts_at, "
            " (SELECT COUNT(*) FROM seats WHERE event_id = e.id AND blocked = 0) AS seats, "
            " COUNT(t.id) AS sold, COUNT(t.used_at) AS arrived, "
            " COALESCE(SUM(t.price), 0) AS money "
            "FROM events e LEFT JOIN tickets t ON t.event_id = e.id "
            "AND t.cancelled_at IS NULL "
            "WHERE e.organiser_id = ? GROUP BY e.id ORDER BY e.starts_at DESC",
            (organiser["id"],))
        venues = con.execute("SELECT * FROM venues WHERE organiser_id = ? ORDER BY venue",
                             (organiser["id"],))
        return {"events": [dict(e) for e in events], "venues": [dict(v) for v in venues]}


def visitors(query, organiser):
    with database() as con:
        rows = con.execute(
            "SELECT t.name, t.email, t.seat, t.kind, t.price, t.booked_at, t.used_at, "
            "t.cancelled_at FROM tickets t JOIN events e ON e.id = t.event_id "
            "WHERE e.id = ? AND e.organiser_id = ? ORDER BY t.booked_at",
            (query.get("id"), organiser["id"]))
        return [dict(row) for row in rows]


def check_in(data, organiser):
    ticket_id = read_code(data)
    with database() as con:
        cur = con.execute(
            "UPDATE tickets SET used_at = ? WHERE id = ? AND used_at IS NULL "
            "AND cancelled_at IS NULL "
            "AND event_id IN (SELECT id FROM events WHERE organiser_id = ?)",
            (now_text(), ticket_id, organiser["id"]))
        ticket = con.execute(
            "SELECT t.*, e.organiser_id FROM tickets t JOIN events e ON e.id = t.event_id "
            "WHERE t.id = ?", (ticket_id,)).fetchone()
    if cur.rowcount == 1:
        return {"message": "Welcome, %s! Seat %s" % (ticket["name"], ticket["seat"])}
    if not ticket or ticket["organiser_id"] != organiser["id"]:
        raise Problem("This ticket is not for your event")
    if ticket["cancelled_at"]:
        raise Problem("This ticket was cancelled")
    raise Problem("This ticket was already used")


READ = {"/api/events": list_events, "/api/event": one_event,
        "/api/dashboard": dashboard, "/api/visitors": visitors,
        "/api/me": lambda query, organiser: organiser}
WRITE = {"/api/register": register, "/api/login": login, "/api/logout": logout,
         "/api/add_event": add_event, "/api/lock": lock_seat, "/api/unlock": unlock_seat,
         "/api/pay": pay, "/api/ticket": show_ticket, "/api/qr": qr_picture, "/api/cancel": cancel_ticket,
         "/api/checkin": check_in}
NEED_LOGIN = {"/api/dashboard", "/api/visitors", "/api/add_event", "/api/checkin",
              "/api/logout"}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, kind="application/json", login_token=None):
        body = (json.dumps(body) if kind == "application/json" else body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if login_token is not None:
            self.send_header("Set-Cookie", "organiser=%s; Path=/; HttpOnly; SameSite=Strict; "
                             "Max-Age=%d" % (login_token, LOGIN_SECONDS if login_token else 0))
        self.end_headers()
        self.wfile.write(body)

    def run(self, actions, path, data):
        try:
            if path not in actions:
                raise Problem("Page not found", 404)
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("organiser")
            organiser = find_organiser(cookie.value if cookie else None)
            if path in NEED_LOGIN and not organiser:
                raise Problem("Log in as an organiser first", 401)
            answer = actions[path](data, organiser)
            token = answer.pop("set_login", None) if isinstance(answer, dict) else None
            self.reply(200, answer, login_token=token)
        except Problem as problem:
            self.reply(problem.status, {"message": str(problem)})

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            with open(PAGE_FILE, encoding="utf-8") as page:
                return self.reply(200, page.read(), "text/html")
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        self.run(READ, url.path, query)

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if size > 100000:
            return self.reply(413, {"message": "Too much data"})
        raw = self.rfile.read(size)
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return self.reply(400, {"message": "The data sent was not valid"})
        self.run(WRITE, self.path, data)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    request_queue_size = 100


def start_server():
    for port in range(8000, 8020):
        try:
            return Server(("127.0.0.1", port), Handler)
        except OSError:
            continue
    raise SystemExit("Ports 8000 to 8019 are all busy. Close other servers and retry.")


if __name__ == "__main__":
    if not os.path.exists(PAGE_FILE):
        raise SystemExit("ticket_v2.html is missing. Put it next to ticket_v2.py.")
    create_tables()
    server = start_server()
    address = "http://127.0.0.1:%d" % server.server_port
    print("Server is running. Open this in your browser:", address, flush=True)
    print("Press Ctrl + C here to stop it.", flush=True)
    webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Server stopped.")

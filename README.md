# Event Ticketing

A web app for college events. Organisers publish an event with a seat map, visitors book a seat, and each ticket works only once at the gate.

## Features

- Organiser accounts with hashed passwords
- Seat map made from rows, seats per row, an aisle and VIP rows
- A chosen seat is locked for 10 minutes while the visitor pays
- Signed tickets with a QR code, so changed or fake codes are rejected
- One-time check-in, visitor list and cancellation deadline

Payment is a demo. No real money is involved.

## Built with

Python (`http.server`), SQLite, HTML, CSS and JavaScript

## Run it

```bash
python -m pip install -r requirements.txt
python ticket_v2.py
```

Then open http://127.0.0.1:8000

## How double booking is prevented

Checking a seat and locking it happen in one database update:

```sql
UPDATE seats SET held_by = ?, held_until = ?
WHERE id = ? AND blocked = 0 AND ticket_id IS NULL AND held_until <= ?
```

If two people click the same seat together, only one update changes a row. The other person is asked to choose another seat.

## Next

- Move the backend to FastAPI
- Camera scanning at the gate
- Deploy it online

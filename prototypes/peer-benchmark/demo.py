# SPDX-License-Identifier: Apache-2.0
"""Run one comparison with invented firms and write the page for the conversation.

    python demo.py [page.html]
"""
from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

from protocol import MIN_GROUP, Firm, KeyHolder, Refused, Server, create_round

# (area, question, share of firms that say yes)
QUESTIONS = [
    ("Zugang", "Zweiter Faktor für alle Konten mit Fernzugriff", 0.6),
    ("Zugang", "Getrennte Konten für Administratoren", 0.45),
    ("Zugang", "Konten ausgeschiedener Mitarbeiter am selben Tag gesperrt", 0.35),
    ("Daten", "Backup, das vom Firmennetz getrennt ist", 0.5),
    ("Daten", "Wiederherstellung im letzten Jahr geprobt", 0.2),
    ("Daten", "Alle Laptops verschlüsselt", 0.9),
    ("Technik", "Sicherheitsupdates binnen 14 Tagen", 0.55),
    ("Technik", "Liste aller Geräte und Programme ist aktuell", 0.3),
    ("Menschen", "Schulung gegen Phishing mindestens einmal im Jahr", 0.65),
    ("Menschen", "Notfallplan mit Telefonnummern auf Papier", 0.0),
]
CLASSES = [("10 bis 49 Beschäftigte", 9), ("50 bis 249 Beschäftigte", 6), ("ab 250 Beschäftigte", 3)]
HOLDERS = ("Branchenverband", "Wirtschaftsprüfer", "Anwaltskanzlei")


def main() -> int:
    rng = random.Random(7)
    firms = [Firm(f"Firma {c + 1}{chr(65 + i)}", name) for c, (name, n) in enumerate(CLASSES) for i in range(n)]
    members = {f.name: (f.size_class, f.identity) for f in firms}
    holders = [KeyHolder(name, dict(members)) for name in HOLDERS]
    texts = [q[1] for q in QUESTIONS]
    truth: dict[str, list[list[bool]]] = {}

    start = time.perf_counter()
    round_ = create_round("Probelauf", texts, holders)
    server = Server(round_)
    for firm in firms:
        answers = [rng.random() < q[2] for q in QUESTIONS]
        truth.setdefault(firm.size_class, []).append(answers)
        server.receive(firm.upload(round_, answers))
    print(f"{len(firms)} firms sent {len(server.uploads[0].answers) / 1e6:.1f} MB each")

    refusals = {}
    for label, uploads in (("single", server.uploads[:1]), ("small", server.uploads[-3:])):
        try:
            holders[0].help_decrypt(round_, uploads)
            print(f"ERROR: {label} request was not refused")
            return 1
        except Refused as e:
            refusals[label] = str(e)
            print(f"Attack '{label}': {e}")

    results = server.finish(holders)
    seconds = time.perf_counter() - start
    for name, result in results.items():
        counts = [sum(a[i] for a in truth[name]) for i in range(len(QUESTIONS))]
        for share, count in zip(result["shares"], counts):
            exact, shown = 100 * count / result["firms"], share["percent"]
            fits = {"about": abs(exact - shown) <= 5.01, "at_most": exact <= shown, "at_least": exact >= shown}
            assert fits[share["kind"]], (name, share, count)
    try:
        server.finish(holders)
        return 1
    except Refused as e:
        refusals["again"] = str(e)
        print(f"Attack 'again': {e}")
    print(f"Results for {len(results)} of {len(CLASSES)} size classes agree with the plain count, {seconds:.1f} s")

    data = {
        "questions": [{"area": q[0], "text": q[1]} for q in QUESTIONS],
        "classes": [{"name": n, "firms": k, "shares": results.get(n, {}).get("shares")} for n, k in CLASSES],
        "min": MIN_GROUP,
        "holders": HOLDERS,
        "seconds": round(seconds, 1),
        "megabytes": round(len(server.uploads[0].answers) / 1e6, 1),
        # Taken from the middle: the first bytes are only a file header.
        "uploads": [
            {"firm": u.firm, "class": u.size_class, "hex": u.answers[400_000 : 400_000 + 48].hex()}
            for u in server.uploads
        ],
    }
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "page.html")
    template = Path(__file__).with_name("page.template.html").read_text(encoding="utf-8")
    # "<" is escaped so that no text can end the script element.
    out.write_text(template.replace("/*DATA*/null", json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")), encoding="utf-8")
    print(f"Page written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

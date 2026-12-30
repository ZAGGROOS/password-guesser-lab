#!/usr/bin/env python3
"""
Password Guesser Lab
An EDUCATIONAL password-guessing simulator that runs 100% locally.

It demonstrates — on a demo password that YOU choose — how attackers
guess passwords, level by level:

  Level 1  Common passwords        the world's most leaked passwords
  Level 2  Dictionary + mutations  base words with capitalisation,
                                   leet-speak, and appended digits/years
  Level 3  Brute force             every combination, for short passwords
  Level 4  Estimation only         for strong passwords: instead of
                                   running forever, it calculates the
                                   search space and the estimated time

The point of the lab is defensive: watch a weak password fall in
milliseconds, then watch a strong one become practically unguessable.

Safety by design: local only, no network, no accounts, no hash files —
and hard caps on attempts so a demo can never run away.

Usage:
  python3 password_guesser.py demo MyDemoPass1
  python3 password_guesser.py demo ab12 --max-brute-length 4
  python3 password_guesser.py create          # create a strong password, then attack it
  python3 password_guesser.py create phrase   # create a passphrase, then attack it
  python3 password_guesser.py compare Ahmed2024 'Tr7!falcon-River-92'
  python3 password_guesser.py table       # crack time by length, 6-16 chars
  python3 password_guesser.py mutations ahmed   # preview attacker mutations
  python3 password_guesser.py lockout Ahmed2024
                                          # online lockout vs offline speed
  python3 password_guesser.py targeted Ahmed1998 ahmed 1998 ahly
                                          # targeted guessing from demo
                                          # personal-info tokens YOU invent
"""
import itertools
import random
import secrets
import string
import sys
import time

# ---------------------------------------------------------------- Level 1
COMMON_PASSWORDS = [
    "123456", "123456789", "12345678", "12345", "1234567890", "1234567",
    "qwerty", "password", "password1", "password123", "111111", "123123",
    "abc123", "1234", "123", "1234567891", "123321", "654321", "555555",
    "000000", "admin", "admin123", "root", "letmein", "welcome", "welcome1",
    "monkey", "dragon", "football", "baseball", "iloveyou", "master",
    "sunshine", "ashley", "michael", "ninja", "mustang", "shadow",
    "superman", "batman", "trustno1", "hello123", "freedom", "whatever",
    "qwerty123", "123qwe", "1q2w3e", "1q2w3e4r", "qazwsx", "starwars",
    "charlie", "thomas", "jordan", "hunter", "buster", "soccer",
    "hockey", "killer", "george", "computer", "michelle", "jessica",
    "pepper", "1111", "zxcvbnm", "121212", "222222", "333333", "444444",
    "7777777", "888888", "999999", "159357", "112233", "102030", "252525",
    "ahmed", "mohamed", "ahmed123", "mohamed123", "egypt", "cairo",
    "samsung", "iphone", "facebook", "youtube", "google", "internet",
]

# ---------------------------------------------------------------- Level 2
BASE_WORDS = [
    "password", "admin", "user", "login", "secret", "power", "super",
    "master", "king", "queen", "prince", "love", "life", "free", "star",
    "moon", "sun", "fire", "water", "rock", "gold", "silver", "iron",
    "ahmed", "mohamed", "omar", "ali", "sara", "mona", "egypt", "cairo",
    "nile", "zamalek", "ahly", "real", "barca", "liverpool", "arsenal",
    "tiger", "lion", "eagle", "falcon", "wolf", "dragon", "phoenix",
    "shadow", "storm", "thunder", "matrix", "cyber", "hacker", "linux",
    "python", "java", "code", "dev", "tech", "data", "cloud", "net",
]

LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})


def mutations(word: str):
    """Generate the classic mutations attackers apply to a base word."""
    seen = set()

    def emit(candidate):
        if candidate not in seen:
            seen.add(candidate)
            yield candidate

    yield from emit(word)
    yield from emit(word.capitalize())
    yield from emit(word.upper())
    yield from emit(word.translate(LEET))
    yield from emit(word.capitalize().translate(LEET))
    for suffix in ("1", "12", "123", "!", "2023", "2024", "2025", "2026"):
        yield from emit(word + suffix)
        yield from emit(word.capitalize() + suffix)
    for year in range(1990, 2011):
        yield from emit(word + str(year))
        yield from emit(word.capitalize() + str(year))


def dictionary_candidates():
    for word in BASE_WORDS:
        yield from mutations(word)


# ---------------------------------------------------------------- Level 3
BRUTE_CHARSETS = [
    ("digits", string.digits),
    ("lowercase", string.ascii_lowercase),
    ("lowercase + digits", string.ascii_lowercase + string.digits),
    ("letters + digits", string.ascii_letters + string.digits),
]


def brute_candidates(charset: str, max_length: int):
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


# ---------------------------------------------------------------- engine
def try_candidates(target: str, candidates, cap: int):
    """Try candidates until found or cap reached. Returns a result dict."""
    attempts = 0
    start = time.perf_counter()
    for cand in candidates:
        attempts += 1
        if cand == target:
            elapsed = time.perf_counter() - start
            return {"found": True, "attempts": attempts, "seconds": elapsed}
        if attempts >= cap:
            break
    elapsed = time.perf_counter() - start
    return {"found": False, "attempts": attempts, "seconds": elapsed}


def estimate_bruteforce(target: str, rate_per_sec: float) -> dict:
    """Level 4: calculate the full search space instead of running it."""
    size = 0
    if any(c.islower() for c in target):
        size += 26
    if any(c.isupper() for c in target):
        size += 26
    if any(c.isdigit() for c in target):
        size += 10
    if any(not c.isalnum() for c in target):
        size += 33
    space = size ** len(target) if size else 0
    seconds = (space / rate_per_sec) if rate_per_sec > 0 else float("inf")
    return {"charset_size": size, "space": space, "seconds": seconds}


def human_time(seconds: float) -> str:
    if seconds < 1:
        return f"{seconds*1000:.0f} milliseconds"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds/60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    if seconds < 31557600:
        return f"{seconds/86400:.1f} days"
    years = seconds / 31557600
    if years < 1000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years:,.0f} years"
    return "millions of years and more"


def run_demo(target: str, max_brute_length: int = 4, cap: int = 500_000) -> dict:
    """Run all levels in order; pure logic separated from printing."""
    report = {"target_length": len(target), "levels": []}
    measured_rate = 200_000.0  # fallback until a level measures a real rate

    # Level 1 — common passwords
    r = try_candidates(target, iter(COMMON_PASSWORDS), cap)
    report["levels"].append({"level": 1, "name": "Common passwords", **r})
    if r["found"]:
        report["found_by"] = 1
        return report
    if r["seconds"] > 0:
        measured_rate = r["attempts"] / r["seconds"]

    # Level 2 — dictionary + mutations
    r = try_candidates(target, dictionary_candidates(), cap)
    report["levels"].append({"level": 2, "name": "Dictionary + mutations", **r})
    if r["found"]:
        report["found_by"] = 2
        return report
    if r["seconds"] > 0:
        measured_rate = r["attempts"] / r["seconds"]

    # Level 3 — brute force (short passwords only, by design)
    found = False
    total_attempts = 0
    total_seconds = 0.0
    if len(target) <= max_brute_length:
        for label, charset in BRUTE_CHARSETS:
            if not all(c in charset for c in target):
                continue
            r = try_candidates(target, brute_candidates(charset, max_brute_length), cap)
            total_attempts += r["attempts"]
            total_seconds += r["seconds"]
            if r["found"]:
                found = True
                report["levels"].append({
                    "level": 3, "name": f"Brute force ({label})",
                    "found": True, "attempts": total_attempts, "seconds": total_seconds,
                })
                break
    if found:
        report["found_by"] = 3
        return report
    if total_attempts:
        report["levels"].append({
            "level": 3, "name": "Brute force",
            "found": False, "attempts": total_attempts, "seconds": total_seconds,
        })
        if total_seconds > 0:
            measured_rate = total_attempts / total_seconds

    # Level 4 — estimation only
    est = estimate_bruteforce(target, measured_rate)
    report["levels"].append({"level": 4, "name": "Estimation", **est, "rate": measured_rate})
    report["found_by"] = None
    return report


PASSPHRASE_WORDS = [
    "river", "falcon", "desert", "pyramid", "coffee", "window", "garden", "silver",
    "orange", "planet", "bridge", "candle", "harbor", "meadow", "rocket", "saffron",
    "tiger", "velvet", "walnut", "anchor", "breeze", "copper", "dolphin", "mountain",
    "thunder", "rainbow", "castle", "lantern", "compass", "journey", "harvest", "shadow",
]


def create_password(length: int = 16) -> str:
    """Create a strong random password (all character classes guaranteed)."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(not c.isalnum() for c in pw)):
            return pw


def create_passphrase(words: int = 4) -> str:
    parts = random.SystemRandom().sample(PASSPHRASE_WORDS, words)
    return "-".join(parts) + str(secrets.randbelow(90) + 10)


def print_report(target: str, report: dict) -> None:
    print("=" * 64)
    print(f"Password Guesser Lab — demo target: {'*' * len(target)} ({len(target)} chars)")
    print("=" * 64)
    for lv in report["levels"]:
        if lv["level"] in (1, 2, 3):
            rate = (lv["attempts"] / lv["seconds"]) if lv["seconds"] > 0 else 0
            status = "FOUND" if lv["found"] else "not found"
            print(f"Level {lv['level']} — {lv['name']:<26} {status:<9} "
                  f"after {lv['attempts']:,} attempts in {lv['seconds']:.3f}s ({rate:,.0f}/s)")
        else:
            print(f"Level 4 — Estimation: charset of {lv['charset_size']} symbols, "
                  f"search space {lv['space']:,} combinations")
            print(f"          At the measured local rate (~{lv['rate']:,.0f}/s) a full brute force "
                  f"would take about {human_time(lv['seconds'])}.")
    print("-" * 64)
    if report["found_by"]:
        lv = report["levels"][-1]
        print(f"Result: GUESSED at level {report['found_by']} after {lv['attempts']:,} attempts "
              f"in {lv['seconds']:.3f} seconds.")
        print("Lesson: passwords built from common words, names, years or short")
        print("combinations fall fast. Length + randomness is what protects you —")
        print("compare with Password Guard (the sister project) to build a strong one.")
    else:
        print("Result: NOT guessed within the lab's caps — this password's shape")
        print("resists common, dictionary and short brute-force guessing.")
        print("Lesson: this is what 'strong' looks like. Keep it unique per account")
        print("and add two-factor authentication on top.")


def compare(pw1: str, pw2: str) -> dict:
    """Attack two demo passwords and return both reports (pure logic)."""
    return {"first": run_demo(pw1), "second": run_demo(pw2)}


def _summary_line(label: str, report: dict) -> str:
    if report["found_by"]:
        lv = report["levels"][-1]
        return (f"{label}: GUESSED at level {report['found_by']} "
                f"after {lv['attempts']:,} attempts in {lv['seconds']:.3f}s")
    est = report["levels"][-1]
    return (f"{label}: NOT guessed - full brute force estimated at "
            f"{human_time(est['seconds'])}")


def print_compare(pw1: str, pw2: str, result: dict) -> None:
    print("=" * 64)
    print("Password Guesser Lab - side-by-side comparison")
    print("=" * 64)
    print(_summary_line(f"Password A ({'*' * len(pw1)}, {len(pw1)} chars)", result["first"]))
    print(_summary_line(f"Password B ({'*' * len(pw2)}, {len(pw2)} chars)", result["second"]))
    print("-" * 64)
    a, b = result["first"]["found_by"], result["second"]["found_by"]
    if a and not b:
        print("Verdict: B is far stronger - A fell to guessing, B did not.")
    elif b and not a:
        print("Verdict: A is far stronger - B fell to guessing, A did not.")
    elif a and b:
        print("Verdict: both fell to guessing - compare the attempt counts above;")
        print("the one that survived more attempts is stronger, but neither is safe.")
    else:
        print("Verdict: neither fell within the lab's caps - compare the estimates")
        print("above; the longer estimated time is the stronger shape.")


# ---------------------------------------------------------------- table
TABLE_CHARSETS = [
    ("lowercase (26)", 26),
    ("letters+digits (62)", 62),
    ("+symbols (95)", 95),
]
TABLE_RATE = 10_000_000_000  # guesses/second: a fast offline cracking rig


def length_table(min_length: int = 6, max_length: int = 16,
                 rate_per_sec: float = TABLE_RATE) -> list:
    """Estimated average brute-force time per length and charset (pure logic).

    Average = half the search space: on average the attacker finds the
    password halfway through trying every combination.
    """
    rows = []
    for length in range(min_length, max_length + 1):
        row = {"length": length, "times": {}}
        for label, size in TABLE_CHARSETS:
            space = size ** length
            row["times"][label] = (space / 2) / rate_per_sec
        rows.append(row)
    return rows


def _table_time(seconds: float) -> str:
    years = seconds / 31557600
    if years >= 1_000_000:
        return f"{years:.1e} years"
    return human_time(seconds)


def print_length_table() -> None:
    print("=" * 72)
    print("Password Guesser Lab - what one more character does")
    print("=" * 72)
    print("Assumptions (printed so you can judge them):")
    print(f"  - Attacker speed: {TABLE_RATE:,} guesses/second (fast offline cracking)")
    print("  - Average case: the password is found halfway through the search space")
    print("  - The password is RANDOM within its charset; human-chosen patterns")
    print("    (names, words, years) fall far faster - see levels 1-2 of the demo")
    print()
    header = f"{'Length':<8}" + "".join(f"{label:<22}" for label, _ in TABLE_CHARSETS)
    print(header)
    print("-" * len(header))
    for row in length_table():
        cells = "".join(f"{_table_time(row['times'][label]):<22}"
                        for label, _ in TABLE_CHARSETS)
        print(f"{row['length']:<8}{cells}")
    print("-" * len(header))
    print("Lesson: every extra character multiplies the attacker's work by the")
    print("whole charset size. Length is the cheapest strength there is - a")
    print("random 14+ character password (or a multi-word passphrase) puts")
    print("brute force out of reach even at this speed.")


# ---------------------------------------------------------------- mutations preview
MAX_BASE_WORD_LENGTH = 32


def mutations_preview(word: str) -> dict:
    """Categorized sample + total of the mutations tried on one base word."""
    all_mutations = list(mutations(word))
    available = set(all_mutations)
    categories = {
        "capitalization": [word, word.capitalize(), word.upper()],
        "leet-speak": [word.translate(LEET), word.capitalize().translate(LEET)],
        "digits/symbols appended": [word + s for s in ("1", "12", "123", "!")]
                                   + [word.capitalize() + s for s in ("1", "123", "!")],
        "years appended": [word + y for y in ("1990", "2000", "2024", "2026")]
                          + [word.capitalize() + y for y in ("1995", "2024")],
    }
    sample = {name: [c for c in dict.fromkeys(cands) if c in available]
              for name, cands in categories.items()}
    return {"word": word, "total": len(all_mutations), "sample": sample}


def print_mutations_preview(word: str) -> None:
    preview = mutations_preview(word)
    print("=" * 64)
    print(f"Password Guesser Lab - mutations of one base word: {word!r}")
    print("=" * 64)
    print("This is the family of guesses an attacker builds from a single")
    print("name/word (a sample per trick; the lab tries every one):")
    for name, candidates in preview["sample"].items():
        if candidates:
            print(f"\n  {name}:")
            print(f"    {', '.join(candidates)}")
    print(f"\nTotal mutations of {word!r} in this lab: {preview['total']}")
    print("Lesson: the whole family is only dozens of guesses. Real attackers")
    print("run the same tricks over millions of names and dictionary words,")
    print("so a password that is one word in any of these disguises falls in")
    print("the first seconds. Unrelated words combined, or true randomness,")
    print("is what survives - try the create mode to see the difference.")


# ---------------------------------------------------------------- lockout simulation
# Stated assumptions, printed with the results so they can be judged:
OFFLINE_RATE = TABLE_RATE          # 10 billion/s: hash leaked, fast rig
ONLINE_RATE = 10                   # guesses/s against a live login page
LOCKOUT_ATTEMPTS = 5               # failed attempts before the account locks
LOCKOUT_SECONDS = 15 * 60          # ...for 15 minutes


def guess_number(target: str):
    """How many guesses until this password falls, and how we know.

    Exact position if the lab's level 1-2 lists contain it; otherwise the
    average brute-force position (half the search space) as an estimate.
    Returns (attempts, basis) where basis explains the number.
    """
    for i, cand in enumerate(COMMON_PASSWORDS, 1):
        if cand == target:
            return i, "exact position in the common-password list (level 1)"
    offset = len(COMMON_PASSWORDS)
    for i, cand in enumerate(dictionary_candidates(), 1):
        if cand == target:
            return offset + i, "exact position in dictionary + mutations (level 2)"
    est = estimate_bruteforce(target, 1.0)
    return max(1, est["space"] // 2), (
        "estimated average brute-force position (half the search space); "
        "the lab's wordlists do not contain it")


def lockout_simulation(target: str) -> dict:
    """Compare survival time: offline vs online vs online + lockout.

    Pure logic. The same guess count is priced at three very different
    speeds; that contrast is the whole lesson.
    """
    attempts, basis = guess_number(target)
    locks = max(0, (attempts - 1) // LOCKOUT_ATTEMPTS)
    scenarios = [
        {"name": "Offline (password hash leaked, fast cracking rig)",
         "rate": f"{OFFLINE_RATE:,} guesses/second",
         "seconds": attempts / OFFLINE_RATE},
        {"name": "Online, NO lockout (guessing against the live login)",
         "rate": f"{ONLINE_RATE} guesses/second",
         "seconds": attempts / ONLINE_RATE},
        {"name": f"Online WITH lockout ({LOCKOUT_ATTEMPTS} tries, then "
                 f"{LOCKOUT_SECONDS // 60} minutes locked)",
         "rate": f"about {LOCKOUT_ATTEMPTS / LOCKOUT_SECONDS * 86400:.0f} guesses/day",
         "seconds": locks * LOCKOUT_SECONDS + attempts / ONLINE_RATE},
    ]
    return {"attempts": attempts, "basis": basis, "scenarios": scenarios}


def print_lockout_simulation(target: str) -> None:
    sim = lockout_simulation(target)
    print("=" * 72)
    print(f"Password Guesser Lab - lockout simulation: {'*' * len(target)} "
          f"({len(target)} chars)")
    print("=" * 72)
    print(f"Guesses needed to reach this password: {sim['attempts']:,}")
    print(f"  ({sim['basis']})")
    print("\nAssumptions (printed so you can judge them):")
    print(f"  - Offline: {OFFLINE_RATE:,} guesses/second (fast rig, leaked hash)")
    print(f"  - Online without lockout: {ONLINE_RATE} guesses/second")
    print(f"  - Online with lockout: {LOCKOUT_ATTEMPTS} failed tries lock the "
          f"account for {LOCKOUT_SECONDS // 60} minutes")
    print()
    for scenario in sim["scenarios"]:
        print(f"  {scenario['name']}")
        print(f"    at {scenario['rate']}: falls in "
              f"{_table_time(scenario['seconds'])}")
    print("\nLesson: the password did not change - the SPEED did. Lockout and")
    print("rate-limiting turn online guessing from seconds into years, which")
    print("is why services lock accounts and why you should never disable it.")
    print("But lockout cannot help once a hash leaks (offline row), and it")
    print("cannot stop an attacker who already knows your password from")
    print("another site. That is what two-factor authentication is for: even")
    print("the correct password is not enough on its own. Strong + unique +")
    print("2FA covers all three rows.")


# ---------------------------------------------------------------- targeted guessing
MAX_TOKENS = 6
MAX_TOKEN_LENGTH = 32
MAX_TARGETED_ATTEMPTS = 200_000
TARGETED_SEPARATORS = ["", "-", "_", ".", "!"]


def targeted_candidates(tokens):
    """Guesses built from personal-info tokens the user invents for the demo.

    Single tokens with the usual mutations, then pairs joined the ways
    people join them (name+year, name+team, team+year...), each pair also
    capitalised and with a trailing digit/symbol. Deduplicated.
    """
    seen = set()

    def emit(candidate):
        if candidate not in seen:
            seen.add(candidate)
            yield candidate

    for token in tokens:
        for candidate in mutations(token):
            yield from emit(candidate)
    for first in tokens:
        for second in tokens:
            if first == second:
                continue
            for sep in TARGETED_SEPARATORS:
                joined = first + sep + second
                yield from emit(joined)
                yield from emit(joined.capitalize())
                yield from emit(first.capitalize() + sep + second)
                yield from emit(joined + "!")
                yield from emit(joined + "1")
                yield from emit(joined.translate(LEET))


def targeted_attack(target: str, tokens, cap: int = MAX_TARGETED_ATTEMPTS) -> dict:
    """Run the targeted candidate list against a demo password (pure logic)."""
    result = try_candidates(target, targeted_candidates(tokens), cap)
    return {"tokens": list(tokens), "cap": cap, **result}


def print_targeted_attack(target: str, tokens) -> None:
    print("=" * 72)
    print("Password Guesser Lab - targeted guessing demo")
    print("=" * 72)
    print("The tokens you typed are used ONLY in this run, on this machine:")
    print("never stored, never sent anywhere. Still, use invented/demo")
    print("tokens here, not real personal details - and remember your shell")
    print("may keep the command in its history.")
    print(f"\nDemo tokens: {', '.join(tokens)}")
    print(f"Demo target: {'*' * len(target)} ({len(target)} chars)\n")
    result = targeted_attack(target, tokens)
    if result["found"]:
        print(f"Result: GUESSED after {result['attempts']:,} targeted guesses "
              f"in {result['seconds']:.3f} seconds.")
        print("\nLesson: an attacker who knows a few facts about you - your")
        print("name, birth year, team, pet - does not guess randomly. They")
        print("combine exactly those facts, and the whole family is only")
        print("thousands of guesses. A password built from your own life")
        print("falls to someone who knows your life. Use unrelated words or")
        print("true randomness instead (see the create mode), unique per")
        print("account, with two-factor authentication on top.")
    else:
        print(f"Result: NOT guessed within {result['attempts']:,} targeted "
              f"guesses (cap {result['cap']:,}).")
        print("\nLesson: this password is not built from the demo facts, so")
        print("knowing them did not help. That is the goal - a password with")
        print("no connection to your name, year, team or family, unique per")
        print("account, with two-factor authentication on top.")


def main() -> None:
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    if args[0] == "create":
        # Create a password FOR the user, then immediately attack it in the
        # lab so they can see with their own eyes that it resists guessing.
        if len(args) > 1 and args[1] == "phrase":
            created = create_passphrase()
            print(f"Your new passphrase: {created}")
        else:
            created = create_password()
            print(f"Your new password: {created}")
        print("Now the lab attacks it with every level...\n")
        report = run_demo(created)
        print_report(created, report)
        return
    if args[0] == "compare":
        if len(args) < 3:
            print("Usage: python3 password_guesser.py compare <password-A> <password-B>")
            return
        print_compare(args[1], args[2], compare(args[1], args[2]))
        return
    if args[0] == "table":
        print_length_table()
        return
    if args[0] == "mutations":
        if len(args) < 2:
            print("Usage: python3 password_guesser.py mutations <base-word>")
            return
        word = args[1]
        if len(word) > MAX_BASE_WORD_LENGTH:
            print(f"Error: base word must be at most {MAX_BASE_WORD_LENGTH} characters - this previews one name/word, not a full password.")
            return
        print_mutations_preview(word)
        return
    if args[0] == "lockout":
        if len(args) < 2:
            print("Usage: python3 password_guesser.py lockout <demo-password>")
            return
        print_lockout_simulation(args[1])
        return
    if args[0] == "targeted":
        if len(args) < 2:
            print("Usage: python3 password_guesser.py targeted <demo-password> [token ...]")
            print("Example: python3 password_guesser.py targeted Ahmed1998 ahmed 1998 ahly")
            return
        target = args[1]
        tokens = args[2:]
        if not tokens:
            print("Invent demo personal-info tokens (NOT real details).")
            print("They are used only in this run and never stored or sent.")
            for label in ("a name", "a birth year", "a team/favourite word"):
                value = input(f"  Demo token - {label} (blank to skip): ").strip()
                if value:
                    tokens.append(value)
        if not tokens:
            print("Error: at least one demo token is needed.")
            return
        if len(tokens) > MAX_TOKENS:
            print(f"The lab caps targeted demos at {MAX_TOKENS} tokens - using the first {MAX_TOKENS}.")
            tokens = tokens[:MAX_TOKENS]
        if any(len(t) > MAX_TOKEN_LENGTH for t in tokens):
            print(f"Error: each token must be at most {MAX_TOKEN_LENGTH} characters - tokens are single facts (a name, a year), not passwords.")
            return
        print_targeted_attack(target, tokens)
        return
    if len(args) < 2 or args[0] != "demo":
        print(__doc__)
        return
    target = args[1]
    max_brute_length = 4
    if "--max-brute-length" in args:
        i = args.index("--max-brute-length")
        try:
            max_brute_length = int(args[i + 1])
        except (IndexError, ValueError):
            print("Error: --max-brute-length must be a number, e.g. --max-brute-length 4")
            return
    if max_brute_length > 6:
        print("The lab caps brute force at length 6 — beyond that, estimation (level 4) is the honest answer.")
        max_brute_length = 6
    report = run_demo(target, max_brute_length=max_brute_length)
    print_report(target, report)


if __name__ == "__main__":
    main()

# Password Guesser Lab

> **Password Guesser Lab** is a free, educational Python simulator that shows — on a demo password *you* choose — how password guessing actually works, level by level: common passwords, dictionary attacks with mutations, brute force for short passwords, and honest time estimation for strong ones. 100% local, no dependencies, with hard attempt caps by design.

**Topics:** `password-cracking` `cybersecurity` `python` `infosec` `security-tools` `password-security` `education`

## Why?

Reading that "weak passwords are dangerous" is one thing. **Watching** your own demo password fall in 8 attempts is another. This lab exists so you can see the difference between a guessable password and a strong one — with real attempt counts and timings, on your own machine.

It is the offensive-looking mirror of [Password Guard](https://github.com/ZAGGROOS/password-guard): that one builds and rates strong passwords; this one shows how the weak ones die.

## The four levels

| Level | Strategy | What it teaches |
|---|---|---|
| 1 | Common passwords | The world's most leaked passwords are tried first — and they work |
| 2 | Dictionary + mutations | A name/word + capitalisation, leet-speak (`4hm3d`), digits and years (`Ahmed2024`) is not "creative" — it is a pattern |
| 3 | Brute force | Short passwords are pure math: every combination gets tried, quickly |
| 4 | Estimation only | For strong passwords the lab refuses to pretend: it computes the search space and the estimated time instead |

## Usage

You only need Python 3 — no external libraries.

```bash
python3 password_guesser.py demo password
# -> GUESSED at level 1 after 8 attempts

python3 password_guesser.py demo Ahmed2024
# -> GUESSED at level 2 (dictionary + mutations)

python3 password_guesser.py demo ab12
# -> GUESSED at level 3 (brute force)

python3 password_guesser.py demo 'Tr7!falcon-River-92'
# -> NOT guessed; level 4 estimates millions of years
```

Brute force is capped at length 4 by default (raise it with `--max-brute-length`, hard-capped at 6) and every level has an attempt cap — a demo can never run away.

## Or skip the demo: create one, and watch it survive

```bash
python3 password_guesser.py create          # a strong 16-character password
python3 password_guesser.py create phrase   # a memorable passphrase
```

`create` generates a password for you — then immediately attacks it with every level of the lab, so you can see with your own eyes that the password you are about to use is one the guesser cannot reach.

## Compare two passwords side by side

```bash
python3 password_guesser.py compare Ahmed2024 'Tr7!falcon-River-92'
```

`compare` attacks both demo passwords and prints a side-by-side verdict — which one fell, at which level, after how many attempts, and which shape is stronger.

## What one more character does

```bash
python3 password_guesser.py table
```

Prints the estimated average brute-force time for random passwords of 6–16 characters, across three charsets (lowercase, letters+digits, +symbols), with the assumptions stated up front: 10 billion guesses/second (a fast offline cracking rig) and the average case of searching half the space. A random 6-character lowercase password falls in milliseconds; at 14+ characters brute force leaves the realm of the possible.

## Preview the mutations of one word

```bash
python3 password_guesser.py mutations ahmed
```

Shows a categorized sample of the guesses an attacker builds from a single name/word — capitalization (`Ahmed`, `AHMED`), leet-speak (`4hm3d`), appended digits/symbols (`ahmed123`, `Ahmed!`) and years (`Ahmed2024`) — plus the total count. The whole family is only dozens of guesses, which is why one disguised word is never a safe password.

## Why account lockout (and 2FA) matter

```bash
python3 password_guesser.py lockout Ahmed2024
```

Prices the *same* guess count at three speeds, with assumptions printed: offline cracking after a hash leak (10 billion guesses/second), online guessing against a live login with no lockout (10/second), and online guessing with lockout (5 failed tries lock the account for 15 minutes). The password does not change — the speed does, and survival goes from instant to years. The mode also shows the limits: lockout cannot help after a hash leak or against a password reused from another site, which is exactly what two-factor authentication covers.

## Targeted guessing: passwords built from your own life

```bash
python3 password_guesser.py targeted Ahmed1998 ahmed 1998 ahly
```

You invent demo personal-info tokens (a name, a birth year, a team — **invented examples, not real details**; tokens are used only in that run, never stored or sent anywhere, though your shell may keep the command in its history). The lab combines them the way a targeted attacker would — mutations, pairs with separators, capitalisation, trailing digits/symbols — and shows how fast a password built from those facts falls. Run it without tokens and it prompts for them instead. Hard caps (6 tokens, 200,000 attempts) keep the demo bounded like every other mode.

## Testing

```bash
python3 -m unittest -v
```

## Safety & scope

This is a **defensive education** tool:

- It only ever guesses a plain-text demo password **you typed yourself**, on your own machine
- No network, no accounts, no hash files, no services are touched
- Attempt and length caps keep every run short and bounded

Never point password-guessing tools at accounts or systems that are not yours.

## License

MIT — use it, modify it and share it freely with attribution.

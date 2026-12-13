"""Build the bundled weak password list.

The asset is compiled from a curated list of common passwords and the numeric or
symbol appendices people add to them. The output is sorted and deduplicated so a
rebuild is byte identical. Run from the project root:

    python scripts/build_weak_list.py
"""

from __future__ import annotations

from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "app" / "iam" / "data" / "weak_passwords.txt"

BASE = [
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
    "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop", "123321",
    "mustang", "1234567890", "michael", "654321", "superman", "1qaz2wsx",
    "7777777", "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
    "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer",
    "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou", "charlie",
    "robert", "thomas", "hockey", "ranger", "daniel", "starwars", "klaster",
    "112233", "george", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcvbn", "555555", "11111111", "131313", "freedom", "777777", "pass",
    "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese",
    "amanda", "summer", "ashley", "nicole", "chelsea", "biteme", "matthew",
    "access", "yankees", "987654321", "dallas", "austin", "thunder", "taylor",
    "matrix", "admin", "welcome", "secret", "root", "toor", "passw0rd",
    "p@ssw0rd", "p@ssword", "qwerty123", "admin123", "welcome123", "letmein123",
    "1q2w3e4r", "1qaz2wsx3edc", "abcd1234", "aaa111", "abc123456", "5211314",
    "5201314", "woaini", "woaini1314", "a123456", "a123456789", "q123456",
    "qq123456", "123456a", "123456abc", "asd123", "asdf1234", "zxcv1234",
    "test123", "test1234", "guest123", "temp1234", "changeme", "changeme123",
    "root123", "admin888", "manager", "manager123", "system", "system123",
    "oracle", "oracle123", "qwe123", "qweasd", "qweasdzxc", "1q2w3e", "q1w2e3r4",
    "abcd123456", "abcabc", "abcabcabc", "letmein1", "welcome1", "admin1",
    "admin12", "admin2024", "guest2024", "test2024", "default123", "pass1234",
    "passw0rd1", "password1", "password12", "password123", "password2024",
    "iloveyou1", "sunshine1", "princess1", "football1", "baseball1", "master123",
    "shadow123", "superman1", "batman123", "trustno1!", "monkey123", "dragon123",
    "mypassword", "newpassword", "newpassword1", "secret123", "secretkey",
    "companyname", "company123", "office123", "work1234", "employee123",
    "member123", "member2024", "order123", "crm12345", "erp12345", "hr123456",
    "finance123", "sales123", "support123", "service123", "reception123",
    "meeting123", "project123", "team1234", "group123", "family123", "love1234",
    "loveyou", "loveyou1", "loveyou123", "520520", "1314520", "5201314520",
    "woaini520", "woaini123", "nihao123", "nihao2024", "china123", "shanghai1",
    "beijing1", "shenzhen1", "hangzhou1", "guangzhou1", "chengdu123",
    "qwerty2024", "qwerty2025", "qwertyui", "asdfghjkl", "zxcvbnm123",
    "asdf123456", "zxcvbnm1", "poiuytrewq", "1qazxsw2", "zaq12wsx", "qazwsxedc",
]

MIXED_CASE_AND_SYMBOL = [
    "Password1", "Password1!", "Password12!", "Password123", "Password123!",
    "P@ssw0rd", "P@ssw0rd1", "P@ssw0rd123", "P@ssw0rd!", "Passw0rd!",
    "Welcome1", "Welcome1!", "Welcome123", "Welcome@123",
    "Admin@123", "Admin123!", "Administrator1", "Root@123",
    "Qwerty1", "Qwerty!23", "Qwerty123!", "Qwerty@123",
    "Iloveyou1", "Iloveyou1!", "Sunshine1", "Sunshine1!",
    "Princess1", "Princess1!", "Football1", "Baseball1",
    "Abcd1234", "Abcd1234!", "Test@123", "Test@1234", "Guest@123",
    "Changeme1", "Changeme1!", "Company@123", "Office@2024",
    "Member@123", "Member@2024", "Finance@123", "Sales@2024",
]

SUFFIXES = [
    "1", "2", "3", "4", "5", "7", "9", "0", "01", "12", "21", "99",
    "123", "321", "111", "666", "888", "007", "520", "1314", "2020", "2021",
    "2022", "2023", "2024", "2025", "1234", "12345", "123456", "1234567",
    "!", "!!", "@", "#", "*", "?", "1!", "12!", "123!", "1@", "123@", "2024!",
]


def build() -> list[str]:
    """Return every entry, normalised, deduplicated and sorted."""

    entries: set[str] = set()
    for item in BASE + MIXED_CASE_AND_SYMBOL:
        entries.add(item.strip().lower())
    for item in BASE:
        for suffix in SUFFIXES:
            entries.add((item + suffix).strip().lower())
    cleaned = {entry for entry in entries if entry and " " not in entry}
    return sorted(cleaned)


def main() -> None:
    """Write the asset and report how many entries it holds."""

    entries = build()
    if len(entries) < 1000:
        raise SystemExit(f"weak list too small: {len(entries)}")
    OUTPUT.write_text("\n".join(entries) + "\n", encoding="utf-8")
    print(f"entries={len(entries)}")
    print(f"longest={max(len(entry) for entry in entries)}")
    print(f"shortest={min(len(entry) for entry in entries)}")
    print(f"path={OUTPUT}")


if __name__ == "__main__":
    main()


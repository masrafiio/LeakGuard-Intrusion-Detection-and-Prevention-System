#!/usr/bin/env python3
"""Creates a fake "student records" CSV to use as the secret that gets smuggled out.
Every name, ID, phone number and email is randomly made up.

Usage:  python3 make_secret.py            (about 10 KB, 150 rows)
"""
import argparse
import random

FIRST = ["Rahim", "Karim", "Nusrat", "Tahmid", "Farhan", "Sadia", "Anika", "Rafi", "Mehjabin", "Arif",
         "Tasnim", "Shuvo", "Lamia", "Imran", "Raisa", "Fahim", "Nabila", "Sakib", "Jannat", "Rifat"]
LAST = ["Hossain", "Rahman", "Islam", "Ahmed", "Chowdhury", "Khan", "Akter", "Sarker", "Uddin", "Haque"]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="secret.csv")
    ap.add_argument("--rows", type=int, default=150, help="150 rows is about 10 KB")
    ap.add_argument("--seed", type=int, default=496, help="same seed = same file every time")
    args = ap.parse_args()

    rnd = random.Random(args.seed)
    lines = ["student_id,name,cgpa,phone,email"]
    for i in range(args.rows):
        first, last = rnd.choice(FIRST), rnd.choice(LAST)
        student_id = f"2{rnd.randint(1, 4)}{rnd.randint(100000, 999999)}"
        cgpa = f"{rnd.uniform(2.0, 4.0):.2f}"
        phone = f"01{rnd.choice('3456789')}{rnd.randint(10000000, 99999999)}"
        email = f"{first.lower()}.{last.lower()}{i}@example.edu"
        lines.append(f"{student_id},{first} {last},{cgpa},{phone},{email}")

    with open(args.out, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {args.out}: {len(lines) - 1} rows")


if __name__ == "__main__":
    main()

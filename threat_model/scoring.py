"""Оцінювання переліку загроз калькулятором CVSS 3.1 курсу (крок 5 ЛР1)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "tools")]
from cvss import base_score
from threats import THREATS

def level(s):
    return ("немає" if s == 0 else "низький" if s < 4 else "середній" if s < 7
            else "високий" if s < 9 else "критичний")

if __name__ == "__main__":
    for t in THREATS:
        s = base_score(t["v"])
        print(f'{t["id"]}\t{s}\t{level(s)}\tR={t["P"]*t["I"]}\t{t["v"]}')

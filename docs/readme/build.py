#!/usr/bin/env python3
"""Draws the README pictures into docs/readme, a dark and a light set.

  npm i @fontsource/unbounded @fontsource/onest
  pip install fonttools brotli uharfbuzz
  python3 docs/readme/build.py path/to/node_modules

GitHub shows SVG without outside fonts, so all text is turned into outlines.
Both fonts are under the SIL Open Font License.
"""
import io, math, pathlib, sys
import uharfbuzz as hb
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "docs/readme"
FONTS = pathlib.Path(sys.argv[1]) / "@fontsource"
W = 800

THEMES = {
    "dark": dict(bg="#000000", fg="#ffffff", mid="#a3a3a3", dim="#6e6e6e", line="#333333"),
    "light": dict(bg="#ffffff", fg="#000000", mid="#525252", dim="#7a7a7a", line="#d0d0d0"),
}


class Font:
    def __init__(self, family, weight):
        self.parts = []
        for subset in ("cyrillic", "latin"):
            path = FONTS / family / "files" / f"{family}-{subset}-{weight}-normal.woff2"
            font = TTFont(path)
            font.flavor = None
            data = io.BytesIO()
            font.save(data)
            self.parts.append((font, font.getGlyphSet(), font.getBestCmap(),
                               hb.Font(hb.Face(data.getvalue()))))
        self.em = self.parts[0][0]["head"].unitsPerEm

    def runs(self, text):
        runs = []
        for char in text:
            index = next((i for i in ((1, 0) if char == " " or ord(char) < 0x400 else (0, 1))
                          if ord(char) in self.parts[i][2]), None)
            if index is None:
                sys.exit(f"No glyph for {char!r}")
            if runs and runs[-1][0] == index:
                runs[-1][1] += char
            else:
                runs.append([index, char])
        return runs

    def layout(self, text, size, x=0., y=0.):
        """Returns path data, end x and the x range of every character."""
        scale, paths, spans = size / self.em, [], []
        for index, run in self.runs(text):
            _, glyphs, _, shaper = self.parts[index]
            buffer = hb.Buffer()
            buffer.add_str(run)
            buffer.guess_segment_properties()
            hb.shape(shaper, buffer)
            for info, pos in zip(buffer.glyph_infos, buffer.glyph_positions):
                pen = SVGPathPen(glyphs, lambda v: f"{v:.1f}".rstrip("0").rstrip("."))
                glyphs[shaper.glyph_to_string(info.codepoint)].draw(TransformPen(
                    pen, (scale, 0, 0, -scale, x + pos.x_offset * scale, y)))
                paths.append(pen.getCommands())
                spans.append((x, x + pos.x_advance * scale))
                x += pos.x_advance * scale
        return paths, x, spans


TITLE, HEAD, BODY, BOLD = (Font("unbounded", 700), Font("unbounded", 500),
                           Font("onest", 400), Font("onest", 600))


class Card:
    def __init__(self, width, height, theme, frame=True):
        self.c, self.width, self.height, self.body = theme, width, height, []
        if frame:
            self.body.append(
                f'<rect x="1" y="1" width="{width - 2}" height="{height - 2}" rx="28" '
                f'fill="{theme["bg"]}" stroke="{theme["line"]}" stroke-width="2"/>')

    def add(self, markup):
        self.body.append(markup)

    def text(self, font, text, size, x, y, color="fg", anchor="start"):
        width = font.layout(text, size)[1]
        x -= {"start": 0, "middle": width / 2, "end": width}[anchor]
        if x < 20 or x + width > self.width - 16:
            sys.exit(f"Does not fit: {text}")
        paths, end, _ = font.layout(text, size, x, y)
        self.add(f'<path fill="{self.c[color]}" d="{"".join(paths)}"/>')
        return x, end

    def save(self, name, theme, style=""):
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / f"{name}-{theme}.svg").write_text(
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.width} {self.height}">'
            f'{style}{"".join(self.body)}</svg>\n')


def hero(c, theme):
    card = Card(W, 470, c)
    size, base = 148, 250
    _, width, _ = TITLE.layout("Atom", size)
    left = (W - width) / 2
    paths, _, spans = TITLE.layout("Atom", size, left, base)
    # The "o" of the name is the nucleus, the orbits repeat docs/logo.svg.
    cx, cy, r = sum(spans[2]) / 2, base - size * .285, size * .295
    for i, (angle, time) in enumerate(((35, 9), (-35, 12))):
        rx, ry = 218, 72
        orbit = f"M{-rx} 0A{rx} {ry} 0 1 1 {rx} 0A{rx} {ry} 0 1 1 {-rx} 0"
        rest = math.radians((200, 310)[i])
        card.add(
            f'<g transform="translate({cx:.1f} {cy:.1f}) rotate({angle})">'
            f'<path d="{orbit}" fill="none" stroke="{c["dim"]}" stroke-width="2"/>'
            f'<circle class="move" r="9" fill="{c["fg"]}"><animateMotion dur="{time}s" '
            f'begin="-{i * 3}s" repeatCount="indefinite" path="{orbit}"/></circle>'
            f'<circle class="rest" r="9" cx="{rx * math.cos(rest):.1f}" '
            f'cy="{ry * math.sin(rest):.1f}" fill="{c["fg"]}"/></g>')
    letters = "".join(p for i, p in enumerate(paths) if i != 2)
    # No scraps of the orbits inside the "m".
    x1, x2 = spans[3]
    card.add(f'<rect x="{x1 + 8:.1f}" y="{base - 78}" width="{x2 - x1 - 16:.1f}" height="78" fill="{c["bg"]}"/>')
    card.add(f'<path d="{letters}" fill="{c["fg"]}" stroke="{c["bg"]}" '
             f'stroke-width="24" stroke-linejoin="round" paint-order="stroke"/>')
    card.add(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{c["fg"]}"/>')
    card.text(BODY, "Лёгкий браузер на Rust для Windows.", 31, W / 2, 396, "fg", "middle")
    card.text(BODY, "Оставь его в фоне, система не почувствует.", 29, W / 2, 438, "mid", "middle")
    card.save("hero", theme,
              "<style>.rest{display:none}@media(prefers-reduced-motion:reduce)"
              "{.move{display:none}.rest{display:inline}}</style>")


# atom-bench, GitHub run 49699326524, 16.12.2026: private working set, MB.
BENCH = (
    ("Пустой, на экране", 85, 205),
    ("Пустой, свёрнут", 72, 147),
    ("6 сайтов, на экране", 795, 851),
    ("6 сайтов, свёрнут", 365, 615),
)


def bench(c, theme):
    card = Card(W, 712, c)
    card.text(HEAD, "Память против Chrome", 38, 40, 74)
    card.text(BODY, "МБ, меньше лучше", 27, 40, 114, "mid")
    for i, (name, atom, chrome) in enumerate(BENCH):
        y = 170 + i * 124
        card.text(BOLD, name, 29, 40, y)
        # Every pair has its own scale: Chrome is the full width.
        for row, (value, color) in enumerate(((atom, "fg"), (chrome, "line"))):
            top, width = y + 16 + row * 32, 560 * value / chrome
            card.add(f'<rect x="40" y="{top}" width="{width:.0f}" height="25" rx="5" fill="{c[color]}"/>')
            card.text(BOLD if row == 0 else BODY, f"{('Atom', 'Chrome')[row]} {value}", 25,
                      40 + width + 12, top + 21, "fg" if row == 0 else "mid")
    card.text(BODY, "Один прогон atom-bench на сервере GitHub.", 25, 40, 678, "mid")
    card.save("bench", theme)


SLEEP = (("Сразу", "Скрыта", "Не рисуется"), ("30 секунд", "Заморожена", "Скрипты стоят"),
         ("5 минут", "Выгружена", "0 МБ"))


def sleep(c, theme):
    card = Card(W, 470, c)
    card.text(HEAD, "Как засыпает вкладка", 38, 40, 74)
    floor = 300
    for i, ((when, state, about), height) in enumerate(zip(SLEEP, (170, 86, 4))):
        x = 40 + i * 246
        fill = (c["fg"], c["dim"], c["dim"])[i]
        card.add(f'<rect x="{x}" y="{floor - height}" width="228" height="{height}" '
                 f'rx="{2 if height < 10 else 12}" fill="{fill}"/>')
        card.text(BODY, when, 26, x, floor + 46, "mid")
        card.text(BOLD, state, 33, x, floor + 88)
        card.text(BODY, about, 26, x, floor + 126, "mid")
    card.save("sleep", theme)


ELEMENTS = (
    ("Ad", "Реклама", "Движок как в Brave"),
    ("Yt", "YouTube", "Без рекламы и вставок"),
    ("Ck", "Cookie", "Сам жмёт «Отклонить»"),
    ("Dk", "Тёмные сайты", "Без расширений"),
    ("Ur", "Чистые ссылки", "Режет метки слежки"),
    ("Hs", "HTTPS", "Везде, где он есть"),
)


def elements(c, theme):
    gap, cell_w, cell_h, top = 14, 393, 218, 88
    card = Card(W, top + 3 * cell_h + 2 * gap, c, frame=False)
    card.text(HEAD, "Модули вместо расширений", 38, 22, 48)
    for i, (symbol, name, about) in enumerate(ELEMENTS):
        x, y = (i % 2) * (cell_w + gap), top + (i // 2) * (cell_h + gap)
        card.add(f'<rect x="{x + 1}" y="{y + 1}" width="{cell_w - 2}" height="{cell_h - 2}" '
                 f'rx="20" fill="{c["bg"]}" stroke="{c["line"]}" stroke-width="2"/>')
        card.text(TITLE, symbol, 72, x + 26, y + 92)
        card.text(BOLD, name, 33, x + 28, y + 149)
        card.text(BODY, about, 27, x + 28, y + 187, "mid")
    card.save("modules", theme)


RULES = (
    ("Бюджет в цифрах", "Тяжёлая функция не выходит, пока не облегчат"),
    ("Не пользуешься — не платишь", "Код грузится при первом нажатии"),
    ("Фон неприкосновенен", "Свёрнутый Atom стремится к нулю"),
    ("Всё выключается", "И не оставляет после себя ни байта"),
    ("Каждая версия с замером", "atom-bench против Brave и Chrome"),
)


def rules(c, theme):
    card = Card(W, 110 + len(RULES) * 104, c)
    card.text(HEAD, "Пять правил", 38, 40, 74)
    for i, (name, about) in enumerate(RULES):
        y = 146 + i * 104
        card.text(TITLE, str(i + 1), 50, 40, y + 22)
        card.text(BOLD, name, 32, 110, y)
        card.text(BODY, about, 27, 110, y + 37, "mid")
    card.save("rules", theme)


def button(name, label, c, theme):
    card = Card(256, 84, c)
    if name == "download":
        card.add(f'<rect x="1" y="1" width="254" height="82" rx="28" fill="{c["fg"]}"/>')
    card.text(BOLD, label, 30, 128, 53, "bg" if name == "download" else "fg", "middle")
    card.save(f"btn-{name}", theme)


for theme, colors in THEMES.items():
    for draw in (hero, bench, sleep, elements, rules):
        draw(colors, theme)
    for name, label in (("download", "Скачать"), ("bench", "Замеры"), ("plan", "План")):
        button(name, label, colors, theme)

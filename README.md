<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/hero-dark.svg"><img src="docs/readme/hero-light.svg" width="100%" alt="Atom. Лёгкий браузер на Rust для Windows. Оставь его в фоне, система не почувствует."></picture>

<a href="https://github.com/Prokurennyy/Atom/releases"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/btn-download-dark.svg"><img src="docs/readme/btn-download-light.svg" width="32%" alt="Скачать"></picture></a>
<a href="docs/BENCH.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/btn-bench-dark.svg"><img src="docs/readme/btn-bench-light.svg" width="32%" alt="Замеры"></picture></a>
<a href="docs/ROADMAP.md"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/btn-plan-dark.svg"><img src="docs/readme/btn-plan-light.svg" width="32%" alt="План"></picture></a>

Ранняя версия для Windows 10 и 11. Интерфейс на русском, украинском и английском.

<br>

<img src="docs/promo.gif" width="100%" alt="Промо-ролик Atom">

[Смотреть в полном качестве, со звуком](docs/promo.mp4)

<br>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/bench-dark.svg"><img src="docs/readme/bench-light.svg" width="100%" alt="Память против Chrome, МБ. Пустой браузер на экране: Atom 85, Chrome 205. Пустой свёрнутый: 72 и 147. Шесть сайтов на экране: 795 и 851. Шесть сайтов свёрнуто: 365 и 615. Один прогон atom-bench на сервере GitHub."></picture>

</div>

<details>
<summary><b>Полные цифры и как мерили</b></summary>

| Сценарий | Браузер | Экран, МБ | Экран, ЦП | Фон, МБ | Фон, ЦП | Процессов |
|---|---|---:|---:|---:|---:|---:|
| Пустой | Atom | 85 | 0,05% | 72 | 0,21% | 8 |
| Пустой | Chrome | 205 | 2,25% | 147 | 0,21% | 16 |
| 6 сайтов | Atom | 795 | 21,20% | 365 | 1,89% | 16 |
| 6 сайтов | Chrome | 851 | 0,67% | 615 | 1,50% | 23 |

Замер от 16.12.2026 на виртуальной машине GitHub, короткий режим, один прогон. Brave там нет.

- **По памяти** Atom легче, больше всего в пустом и свёрнутом виде. Когда сайты на экране, разница небольшая: память ест сам сайт.
- **По процессору** в фоне с сайтами Atom пока чуть уступает Chrome.
- **21,20%** на экране похоже на случайный всплеск: в соседних прогонах было меньше 1%. Нужен замер на обычном компьютере.

Как запустить у себя: [docs/BENCH.md](docs/BENCH.md).

</details>

<div align="center">

<br>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/sleep-dark.svg"><img src="docs/readme/sleep-light.svg" width="100%" alt="Как засыпает вкладка. Сразу скрыта и не рисуется. Через 30 секунд заморожена, скрипты стоят. Через 5 минут выгружена, 0 МБ."></picture>

</div>

Срок выгрузки меняется в настройках. Вкладки со звуком не засыпают, а при нехватке памяти фоновые выгружаются сразу. После перезапуска грузится только активная вкладка.

<div align="center">

<br>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/modules-dark.svg"><img src="docs/readme/modules-light.svg" width="100%" alt="Модули вместо расширений: блокировка рекламы на движке Brave, YouTube без рекламы и спонсорских вставок, отказ от cookie, тёмные сайты, чистые ссылки без меток слежки, HTTPS везде, где он есть."></picture>

</div>

Каждый модуль выключается тумблером. Ещё есть видео без автозапуска, встроенное по клику, остановка анимаций и свои скрипты.

<div align="center">

<br>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/rules-dark.svg"><img src="docs/readme/rules-light.svg" width="100%" alt="Пять правил. 1. Бюджет в цифрах. 2. Не пользуешься — не платишь. 3. Фон неприкосновенен. 4. Всё выключается. 5. Каждая версия с замером против Brave и Chrome."></picture>

</div>

## Установка

Скачай `Atom-Setup-….exe` со страницы [Releases](https://github.com/Prokurennyy/Atom/releases) и запусти. Права администратора не нужны. Если нет движка WebView2, установщик поставит его сам.

Файл пока не подписан, поэтому Windows может предупредить о неизвестном издателе: «Подробнее» → «Выполнить в любом случае».

- Программа: `%LOCALAPPDATA%\Programs\Atom` (или Program Files при установке для всех)
- Данные: `%LOCALAPPDATA%\Atom`
- Удаление: Параметры → Приложения → Atom

Обновления Atom ищет раз в сутки при запуске, сверяет контрольную сумму и предлагает поставить одной кнопкой. Отключается в настройках.

## Как устроен

Окно и вся логика написаны на Rust: [tao](https://github.com/tauri-apps/tao) и [wry](https://github.com/tauri-apps/wry). Страницы показывает WebView2, движок Microsoft Edge, который уже есть в Windows. Рекламу блокирует [adblock-rust](https://github.com/brave/adblock-rust) от Brave.

```
crates/
  atom/         браузер
  atom-core/    логика без окна: сон, история, фильтры, настройки
  atom-bench/   замеры против Brave и Chrome
installer/      установщик
docs/
  ROADMAP.md    план версий
  BENCH.md      как устроены замеры
```

## Сборка

Нужны Windows 10/11 и [Rust](https://rustup.rs).

```powershell
cargo build --release
.\target\release\atom.exe
```

Каждый пуш в `main` собирает браузер, установщик и atom-bench во вкладке **Actions**. Выпуск версии: Actions → **build** → **Run workflow** → номер, например `v0.1.0-alpha.11`.
